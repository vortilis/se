// kubeproxy.go is the kubectl half of the kube-proxy process.
// kubeproxy_process.go owns the process's life cycle — ClusterManager, the
// local license and its tick, the listener and the probes — and builds this half over it:
//   - the visibility policy Store and its access gate on the role's
//     ClusterManager (the role refuses to run without the policy);
//   - the agent registry consumer, access cache and tunnel dialers:
//     the remote provider on ClusterManager, and a rotated or removed agent
//     credential drops the proxy's cached transport;
//   - the token and grant cache and the proxy under /kube/;
//   - /kube/-/: the user's kubeconfig and the setup scripts. Its
//     cluster list is the catalog's, rebuilt per request from the hub's
//     kubeconfig and the agent registry with the catalog's naming rule.
//
// Ready is the policy loaded and the token cache synced — not the license, which
// decides only the seats and the length of leases, on the leader.
package hub

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"k8s.io/client-go/dynamic"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	"vortilis.com/vorpilot/internal/enterprise/impersonationconfig"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccess"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccessconfig"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/kubernetes"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// registrationsPageSize 0 lets the gateway pick its own page size
// (SCOUT_GATEWAY_SNAPSHOT_PAGE_SIZE): it refuses any larger page, and the
// client pages to the end either way.
const registrationsPageSize = 0

// kubeProxyDeps is what the process built for the kubectl half: a ClusterManager
// that impersonates every caller, the validated kubectl access, agent
// enrollment and hub settings (the registry client's limits, the visibility
// store's timings) and the in-cluster access.
type kubeProxyDeps struct {
	inClusterEnv
	Config         *config.Config
	KubeAccess     *kubeaccessconfig.Config
	Enrollment     agentconfig.AgentEnrollmentConfig
	Hub            *hubSettings
	OIDC           *oidcconfig.Config
	ClusterManager *kubernetes.ClusterManager
	// CallerCredential is the one ClusterManager acts with; the proxy stamps
	// its requests with the same decision.
	CallerCredential *impersonationconfig.CallerCredential
	Log              *logpkg.Logger
}

// kubeProxyRole is the kubectl half of the kube-proxy process. The process
// owns the listener, the probes and the license, and forwards the license's
// events (PolicyChanged); the half owns its agent registry consumer.
type kubeProxyRole struct {
	clusterManager *kubernetes.ClusterManager
	registry       *registry.Client // nil without agent enrollment
	remote         remoteClusterDeps
	policy         *visibility.Store
	tokens         *kubeaccess.Store
	proxy          *kubeaccess.Proxy
	// useInterval is how often the tokens with an open stream are recorded.
	useInterval time.Duration

	mu        sync.Mutex
	running   bool          // guarded by mu: Run started
	closed    bool          // guarded by mu
	runDone   chan struct{} // closed when Run returned
	closeOnce sync.Once
}

// newKubeProxyRole builds the role; on error it releases what it built.
func newKubeProxyRole(deps kubeProxyDeps) (*kubeProxyRole, error) {
	cfg, oidcCfg := deps.Config, deps.OIDC
	if deps.Hub == nil {
		return nil, errors.New("the kube-proxy role needs its hub settings")
	}
	policy, err := newClusterVisibilityStore(hubPrepareDeps{
		PrepareDeps: app.PrepareDeps{Config: cfg, Log: deps.Log}, inClusterEnv: deps.inClusterEnv,
	}, oidcCfg, deps.Hub.visibility)
	if err != nil {
		return nil, err
	}
	if policy == nil {
		return nil, errors.New("the kube-proxy role needs the cluster visibility policy")
	}
	r := &kubeProxyRole{clusterManager: deps.ClusterManager, policy: policy, runDone: make(chan struct{})}
	r.remote.log = deps.Log
	// No group prefix: the admin service it is for is built on the main Scout
	// only, never here.
	r.remote.registryClient, r.remote.accessCache, r.remote.provider, _, err = buildAgentEnrollment(cfg, deps.Enrollment, &deps.Hub.catalog, oidcCfg, "", deps.Log)
	if err != nil {
		return nil, err
	}
	r.registry = r.remote.registryClient
	if err := r.build(deps); err != nil {
		r.remote.close()
		return nil, err
	}
	return r, nil
}

// build attaches the gate and the remote provider and builds the token cache
// and the proxy.
func (r *kubeProxyRole) build(deps kubeProxyDeps) error {
	settings, oidcCfg := deps.KubeAccess, deps.OIDC
	policy := r.policy
	deps.ClusterManager.SetAccessGate(newVisibilityAccessGate(policy, catalog.OIDCIdentity(oidcCfg)))

	client, err := dynamic.NewForConfig(deps.InClusterConfig)
	if err != nil {
		return fmt.Errorf("kube access dynamic client: %w", err)
	}
	r.tokens, err = kubeaccess.NewStore(client, kubeaccess.StoreOptions{
		Namespace: deps.PodNamespace, MissLookupQPS: settings.MissLookupQPS,
		LastUsedInterval: settings.LastUsedWriteInterval, Logger: deps.Log,
	})
	r.useInterval = settings.LastUsedWriteInterval
	if err != nil {
		return err
	}
	caBundle, err := readKubeAccessCA(settings.CAFile)
	if err != nil {
		return err
	}
	clusters := kubeaccess.Clusters{ClusterSource: kubeAccessSource{deps.ClusterManager, deps.CallerCredential}}
	r.proxy, err = kubeaccess.NewProxy(kubeaccess.ProxyOptions{
		// /kube/-/kubeconfig and the setup scripts.
		Setup: &kubeaccess.SetupOptions{Members: r.kubeconfigMembers, Credentials: clusters, CABundle: caBundle},
		Store: r.tokens, Clusters: clusters, Policy: policy,
		IsAdmin:          oidcCfg.IsAdminGroups,
		TrustedProxyHops: settings.TrustedProxyHops,
		Limits: kubeaccess.RegistryLimits{
			RequestsPerUser: settings.MaxRequestsPerUser,
			StreamsPerUser:  settings.MaxStreamsPerUser,
			Streams:         settings.MaxStreams,
		},
		TransportCacheSize:    settings.TransportCacheSize,
		Logger:                deps.Log,
		DiagnosticLogInterval: settings.DiagnosticLogInterval,
	})
	if err != nil {
		return err
	}
	if provider := r.remote.provider; provider != nil {
		deps.ClusterManager.SetRemoteRestConfigProvider(provider)
		// The role owns the provider's invalidation slot: a rotated or removed
		// agent credential drops the proxy's cached transport.
		provider.SetInvalidationHandler(func(event registry.AccessCredentialInvalidation) {
			r.proxy.InvalidateCluster(event.ClusterID)
		})
	}
	return nil
}

// Handler serves /kube/ (the proxy parses the raw path itself) and 404s the
// rest; the process answers the probes before it.
func (r *kubeProxyRole) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasPrefix(req.URL.Path, kubeaccess.PathPrefix) {
			r.proxy.ServeHTTP(w, req)
			return
		}
		http.NotFound(w, req)
	})
}

// Ready reports the policy loaded and the token cache synced.
func (r *kubeProxyRole) Ready() bool {
	return r.policy.Snapshot().Loaded() && r.tokens.HasSynced()
}

// Run starts the policy store and the token cache, re-evaluates the proxy on
// every policy change, and blocks until ctx ends. A no-op after Close.
func (r *kubeProxyRole) Run(ctx context.Context) {
	r.mu.Lock()
	if r.running || r.closed {
		r.mu.Unlock()
		return
	}
	r.running = true
	r.mu.Unlock()
	defer close(r.runDone)
	go r.policy.Run(ctx)
	signal, unsubscribe := r.policy.Subscribe()
	defer unsubscribe()
	go r.tokens.Run(ctx)
	go r.proxy.RecordStreams(ctx, r.useInterval)
	for {
		select {
		case <-ctx.Done():
			return
		case <-signal:
			r.proxy.PolicyChanged()
		}
	}
}

// PolicyChanged re-evaluates the proxy after a license change.
func (r *kubeProxyRole) PolicyChanged() { r.proxy.PolicyChanged() }

// Close waits for Run (when it started), then releases the agent registry
// consumer. Idempotent.
func (r *kubeProxyRole) Close() {
	r.closeOnce.Do(func() {
		r.mu.Lock()
		r.closed = true
		running := r.running
		r.mu.Unlock()
		if running {
			<-r.runDone
		}
		if r.remote.provider != nil {
			r.remote.provider.SetInvalidationHandler(nil)
		}
		r.remote.close()
	})
}

// kubeconfigMembers lists the catalog members for /kube/-/kubeconfig without a
// catalog: the hub's kubeconfig clusters and the agent registrations, named by
// the catalog's own rule (catalog.ResolveMembers), so a kubeconfig names its
// contexts after what the UI shows.
func (r *kubeProxyRole) kubeconfigMembers(ctx context.Context) ([]*pbv1.Cluster, error) {
	clusters := r.clusterManager.ListClusters()
	direct := make([]*pbv1.Cluster, 0, len(clusters))
	for _, cluster := range clusters {
		direct = append(direct, kubernetes.DirectClusterProto(cluster))
	}
	var agents []catalog.AgentRecord
	if r.registry != nil {
		registrations, _, err := r.registry.ListRegistrations(ctx, registrationsPageSize)
		if err != nil {
			return nil, fmt.Errorf("list agent registrations: %w", err)
		}
		for _, registration := range registrations {
			// A registration that is not an agent never enters the catalog.
			if record, err := catalog.AgentRecordFromRegistration(registration); err == nil {
				agents = append(agents, record)
			}
		}
	}
	return catalog.ResolveMembers(direct, agents), nil
}
