// agents.go builds what agent enrollment and the cluster catalog add to a
// VorPilot Server process and attaches
// it to the core:
//   - the agent registry client, the replica-local access credential cache,
//     the tunnel dialers and the remote cluster provider (every role with
//     enrollment: main Scout, scout-pf, kube-proxy), and the public
//     AgentEnrollmentAdminService (main Scout only);
//   - the leader-owned catalog (catalog.go), wherever leader election runs;
//   - the provider on ClusterManager, the hooks of ClusterService and
//     DiscoveryService (clusters.go), the agent credential lifecycle
//     (credentials.go).
//
// The clients close after the gRPC server drained (hubRuntime.Close): exec,
// logs and port-forward streams to agent clusters use them until then.
package hub

import (
	"context"
	"fmt"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	"vortilis.com/vorpilot/internal/enterprise/catalogconfig"
	"vortilis.com/vorpilot/internal/enterprise/leadership"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/enterprise/remotecluster"
	"vortilis.com/vorpilot/internal/enterprise/rpc"
	"vortilis.com/vorpilot/internal/kubernetes"
	"vortilis.com/vorpilot/internal/kubernetes/access"
	"vortilis.com/vorpilot/internal/kubernetes/informer"
	"vortilis.com/vorpilot/internal/service"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// remoteClusterDeps is everything agent enrollment adds to a process — the
// registry client, the replica-local access cache and remote provider, the
// admin service, all nil without enrollment — and the cluster catalog, built
// wherever leader election runs, with enrollment or without.
type remoteClusterDeps struct {
	registryClient *registry.Client
	accessCache    *registry.AccessCredentialCache
	provider       *remotecluster.Provider
	adminService   *rpc.AgentEnrollmentAdminService
	catalog        *catalog.Catalog
	log            *logpkg.Logger // reports the close; nil logs nothing
}

// buildAgentEnrollment builds the agent registry consumer and, on main Scout,
// the admin service (with groupPrefix, the impersonation prefix the agent's
// default bindings must carry); everything nil when enrollment is off. On
// error nothing stays open.
func buildAgentEnrollment(
	cfg *config.Config,
	enrollment agentconfig.AgentEnrollmentConfig,
	catalogCfg *catalogconfig.Config,
	oidcCfg *oidcconfig.Config,
	groupPrefix string,
	log *logpkg.Logger,
) (*registry.Client, *registry.AccessCredentialCache, *remotecluster.Provider, *rpc.AgentEnrollmentAdminService, error) {
	if !enrollment.Enabled {
		return nil, nil, nil, nil, nil
	}
	client, err := registry.NewClient(enrollment, registryClientOptions(catalogCfg)...)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("initialize agent registry client: %w", err)
	}
	accessCache, err := registry.NewAccessCredentialCache(
		context.Background(), client,
		enrollment.AccessCacheCapacity,
		enrollment.AccessWatchRetryDelay,
		nil,
		registry.WithAccessWatchGrace(enrollment.AccessWatchGrace),
		registry.WithAccessWatchRetryMaxDelay(enrollment.AccessWatchRetryMaxDelay),
	)
	if err != nil {
		_ = client.Close()
		return nil, nil, nil, nil, fmt.Errorf("initialize access credential cache: %w", err)
	}
	var tunnelDialers remotecluster.TunnelDialerResolver
	if enrollment.TunnelEnabled {
		tunnelDialers, err = remotecluster.NewGatewayDialerResolver(enrollment, log)
		if err != nil {
			accessCache.Close()
			_ = client.Close()
			return nil, nil, nil, nil, fmt.Errorf("initialize remote cluster tunnel dialer: %w", err)
		}
	}
	remoteProvider, err := remotecluster.NewProvider(accessCache, tunnelDialers)
	if err != nil {
		if tunnelDialers != nil {
			_ = tunnelDialers.Close()
		}
		accessCache.Close()
		_ = client.Close()
		return nil, nil, nil, nil, fmt.Errorf("initialize remote cluster provider: %w", err)
	}
	// The dedicated port-forward runtime and the kube-proxy need the same
	// replica-local remote provider, but must not expose the public enrollment
	// administration surface. Only those two reach here off the main Scout:
	// the core builds an App for scout-pf on BuildsApp's word, and the
	// kube-proxy process builds its kubectl half itself (kubeproxy.go).
	if !cfg.IsMainRole() {
		return client, accessCache, remoteProvider, nil, nil
	}
	adminService, err := rpc.NewAgentEnrollmentAdminService(client, oidcCfg, groupPrefix, log)
	if err != nil {
		_ = remoteProvider.Close()
		accessCache.Close()
		_ = client.Close()
		return nil, nil, nil, nil, fmt.Errorf("initialize agent enrollment admin service: %w", err)
	}
	return client, accessCache, remoteProvider, adminService, nil
}

// buildRemoteClusterDeps builds the enrollment consumers and the catalog, then
// attaches them: the remote rest.Config provider to ClusterManager; to
// ClusterService the scope hook (rc-* answer on every replica, the catalog's
// viewer for kubeconfig contexts) and, with the catalog, the source hook; the
// catalog as DiscoveryService's hook (nil discoveryService = not attached).
// policyEnabled selects the catalog viewers: decided by the visibility
// policy (the Store exists, visibility.go) or AdminOnlyAgents.
// Nothing is attached when construction fails, and what was built is closed.
func buildRemoteClusterDeps(
	cfg *config.Config,
	enrollment agentconfig.AgentEnrollmentConfig,
	catalogCfg *catalogconfig.Config,
	oidcCfg *oidcconfig.Config,
	groupPrefix string,
	clusterManager *kubernetes.ClusterManager,
	clusterService *service.ClusterService,
	discoveryService *service.DiscoveryService,
	leaseManager *leadership.LeaseManager,
	policyEnabled bool,
	log *logpkg.Logger,
) (remoteClusterDeps, error) {
	deps := remoteClusterDeps{log: log}
	var err error
	deps.registryClient, deps.accessCache, deps.provider, deps.adminService, err = buildAgentEnrollment(cfg, enrollment, catalogCfg, oidcCfg, groupPrefix, log)
	if err != nil {
		return remoteClusterDeps{}, err
	}
	deps.catalog, err = buildClusterCatalog(cfg, catalogCfg, enrollment, clusterManager, deps.registryClient, leaseManager, log)
	if err != nil {
		deps.close()
		return remoteClusterDeps{}, err
	}
	if deps.provider != nil {
		clusterManager.SetRemoteRestConfigProvider(deps.provider)
	}
	if deps.provider == nil && deps.catalog == nil {
		return deps, nil
	}
	hooks := &clusterHooks{
		agentKeys: deps.provider != nil, clusters: clusterManager, discovery: discoveryService, log: log,
	}
	if deps.catalog != nil {
		hooks.catalog = deps.catalog
		hooks.visibility = catalogVisibility(deps.catalog, oidcCfg, policyEnabled)
	}
	hooks.attach(clusterService)
	return deps, nil
}

// catalogVisibility is the viewer factory of the catalog hooks: decided by the
// visibility policy where the Store exists, AdminOnlyAgents
// otherwise.
func catalogVisibility(clusterCatalog *catalog.Catalog, oidcCfg *oidcconfig.Config, policyEnabled bool) catalog.Visibility {
	if policyEnabled {
		return clusterCatalog.PolicyVisibility(catalog.OIDCIdentity(oidcCfg))
	}
	return catalog.OIDCAdminVisibility(oidcCfg)
}

// close releases what buildAgentEnrollment opened, logging what failed to
// close; idempotent only through its owner's once. The catalog holds nothing
// of its own: LeaseManager.Stop ends its epoch.
func (d remoteClusterDeps) close() {
	if d.provider != nil {
		d.logClose(logpkg.LogTypeKubernetes, "remote cluster provider", d.provider.Close())
	}
	if d.accessCache != nil {
		d.accessCache.Close()
	}
	if d.registryClient != nil {
		d.logClose(logpkg.LogTypeGRPC, "agent registry client", d.registryClient.Close())
	}
}

func (d remoteClusterDeps) logClose(logType, what string, err error) {
	switch {
	case d.log == nil:
	case err != nil:
		d.log.TypedWithFields(logType, map[string]any{"error": err.Error()}).Warn("Failed to close " + what)
	default:
		d.log.TypedInfo(logType, "Closed "+what)
	}
}

// buildAgentCredentialLifecycle builds the replica-local credential lifecycle
// when a remote provider exists (nil otherwise). On a Scout with the catalog,
// every agent credential event also reaches the catalog's health monitor
// (re-check with the new credential; a no-op off the leader).
func buildAgentCredentialLifecycle(
	enrollment agentconfig.AgentEnrollmentConfig,
	remote remoteClusterDeps,
	clusterManager *kubernetes.ClusterManager,
	clients *kubernetes.ClientPool,
	informers *informer.InformerPool,
	sessions *session.SessionManager,
	accessRegistry *access.Registry,
	log *logpkg.Logger,
) *agentCredentialLifecycle {
	if remote.provider == nil {
		return nil
	}
	var observeCredential func(clusterID string, change catalog.AgentCredentialChange)
	if remote.catalog != nil {
		observeCredential = remote.catalog.NotifyAgentCredential
	}
	return newAgentCredentialLifecycle(
		remote.provider, remote.accessCache, clusterManager, clients, informers, sessions, log,
		enrollment, observeCredential, accessScopesOf(accessRegistry))
}

// accessScopesOf hands the credential lifecycle the access registry, or nil —
// a nil *access.Registry must not become a non-nil interface.
func accessScopesOf(registry *access.Registry) accessScopes {
	if registry == nil {
		return nil
	}
	return registry
}
