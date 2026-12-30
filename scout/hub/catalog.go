// catalog.go builds the leader-owned unified cluster catalog of
// a VorPilot Server process;
// clusters.go serves ClusterService and DiscoveryService from it.
//
// APPLICABILITY. The catalog exists in every VorPilot Server:
// a LeaseManager (leader election, standalone in-cluster), not the
// port-forward role. Agent enrollment is not required: the cluster
// visibility policy also governs kubeconfig clusters, and it is enforced
// through the catalog. Desktop (embedded) and the port-forward role
// never build it, and their ClusterService keeps the ClusterManager path.
//
// SOURCES. kubeconfig (adapter over ClusterManager, internal buffer =
// SCOUT_CLUSTER_WATCHER_BUFFER_SIZE), plus — with enrollment only — the
// registry (WatchRegistrations over the shared registry client, backoff from
// the catalog config) and the tunnel census. Without enrollment the catalog
// holds the kubeconfig clusters alone, and its agent discovery and health
// stay idle.
//
// DISCOVERY. ClusterManager is also the discovery-cache backend of the
// catalog's agent populator (SCOUT_CATALOG_DISCOVERY_*), and the catalog backs
// DiscoveryService's hook (clusters.go).
//
// HEALTH. ClusterManager builds the probe clients of the catalog's
// agent health monitor (SCOUT_CATALOG_HEALTH_*); ClusterService answers
// ProbeCluster / ForceRevalidate for agent keys through the catalog
// (clusters.go), and the credential lifecycle reports rotations to it
// (credentials.go).
//
// LIFECYCLE. One RunWhenLeader consumer ("cluster-catalog") runs Catalog.Run
// for every leadership epoch: each epoch starts from an empty view with a
// fresh readiness deadline and ends every subscriber when leadership is lost.
// Shutdown needs no extra step: LeaseManager.Stop (first in Shutdown) waits for
// the consumer, so the catalog is gone before the registry client is closed.
package hub

import (
	"context"
	"fmt"
	"time"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	"vortilis.com/vorpilot/internal/enterprise/catalogconfig"
	"vortilis.com/vorpilot/internal/enterprise/leadership"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/kubernetes"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// clusterCatalogConsumer is the RunWhenLeader consumer name.
const clusterCatalogConsumer = "cluster-catalog"

// leaderRunner is the RunWhenLeader slice of *leadership.LeaseManager.
type leaderRunner interface {
	RunWhenLeader(name string, fn func(ctx context.Context))
}

var _ leaderRunner = (*leadership.LeaseManager)(nil)

// clusterCatalogApplies is the applicability table: leader election, which
// exists only in a standalone VorPilot Server. The embedded /
// consumer-role (port-forward, kube-proxy) checks are implied today (no
// LeaseManager there) and kept explicit so a future wiring change cannot
// silently start the catalog there.
func clusterCatalogApplies(cfg *config.Config, leaseManager *leadership.LeaseManager) bool {
	return leaseManager != nil && !cfg.Embedded && cfg.IsMainRole()
}

// buildClusterCatalog builds and registers the catalog when it applies, nil
// otherwise. registrations is the enrollment registry client, nil without
// enrollment: the catalog then holds the kubeconfig clusters alone. The
// catalog is registered with the LeaseManager as the last step, so a
// construction error registers nothing.
func buildClusterCatalog(
	cfg *config.Config,
	settings *catalogconfig.Config,
	enrollment agentconfig.AgentEnrollmentConfig,
	clusterManager *kubernetes.ClusterManager,
	registrations *registry.Client,
	leaseManager *leadership.LeaseManager,
	log *logpkg.Logger,
) (*catalog.Catalog, error) {
	if !clusterCatalogApplies(cfg, leaseManager) {
		return nil, nil
	}
	// A nil *registry.Client must not become a non-nil interface.
	var source registry.RegistrationSource
	if registrations != nil {
		source = registrations
	}
	clusterCatalog, err := newClusterCatalog(cfg, settings, enrollment, clusterManager, clusterManager,
		catalog.ConfigHealthClients{Configs: clusterManager}, source, log)
	if err != nil {
		return nil, fmt.Errorf("initialize cluster catalog: %w", err)
	}
	registerClusterCatalog(leaseManager, clusterCatalog, settings.RegistryBackoffMax, log)
	sources := "kubeconfig only, no agent enrollment"
	if source != nil {
		sources = "kubeconfig + gateway registry, agent discovery and health"
	}
	log.TypedWithFields(logpkg.LogTypeSystem, map[string]any{
		"ready_timeout":         settings.ReadyTimeout.String(),
		"delta_buffer_size":     settings.DeltaBufferSize,
		"discovery_parallelism": settings.DiscoveryParallelism,
		"health_interval":       settings.HealthInterval.String(),
		"health_connected":      settings.HealthConnectedInterval.String(),
		"health_review":         settings.HealthReviewInterval.String(),
		"health_unhealthy":      settings.HealthUnhealthyAfter.String(),
		"sources":               sources,
	}).Info("Cluster catalog enabled (leader-only)")
	return clusterCatalog, nil
}

// newClusterCatalog assembles the sources, the agent discovery populator,
// the agent health monitor and the catalog core from configuration
// (cfg for the kubeconfig watcher's buffer, settings for the rest). Nothing
// is started. A nil caches disables the populator (agent members are then
// never filled); a nil health leaves agent members UNKNOWN. A nil
// registrations leaves out the registry source and the tunnel census: the
// catalog holds the kubeconfig clusters alone.
func newClusterCatalog(
	cfg *config.Config,
	settings *catalogconfig.Config,
	enrollment agentconfig.AgentEnrollmentConfig,
	clusterManager catalog.ClusterManagerSource,
	caches catalog.DiscoveryCaches,
	health catalog.HealthClients,
	registrations registry.RegistrationSource,
	log *logpkg.Logger,
) (*catalog.Catalog, error) {
	kubeconfigSource, err := catalog.NewKubeconfigSource(clusterManager, cfg.Lifecycle.ClusterManager.WatcherBufferSize, log)
	if err != nil {
		return nil, err
	}
	sources := []catalog.Source{kubeconfigSource}
	var tunnels catalog.TunnelCensusSource
	if registrations != nil {
		registrySource, err := catalog.NewRegistrySource(registrations, catalog.RegistrySourceOptions{
			BackoffMin:    settings.RegistryBackoffMin,
			BackoffMax:    settings.RegistryBackoffMax,
			BackoffJitter: settings.RegistryBackoffJitter(),
			Logger:        log,
		})
		if err != nil {
			return nil, err
		}
		sources = append(sources, registrySource)
		if tunnels, err = tunnelCensusSource(enrollment); err != nil {
			return nil, err
		}
	}
	return catalog.New(catalog.Options{
		ReadyTimeout:    settings.ReadyTimeout,
		DeltaBufferSize: settings.DeltaBufferSize,
		Logger:          log,
		Discovery: catalog.DiscoveryOptions{
			Caches:      caches,
			Parallelism: settings.DiscoveryParallelism,
			RetryMin:    settings.DiscoveryRetryMin,
			RetryMax:    settings.DiscoveryRetryMax,
		},
		Health: catalog.HealthOptions{
			Clients:           health,
			Interval:          settings.HealthInterval,
			RetryInterval:     settings.HealthRetryInterval,
			DegradedAfter:     settings.HealthDegradedAfter,
			UnhealthyAfter:    settings.HealthUnhealthyAfter,
			Freshness:         settings.HealthFreshness,
			ProbeTimeout:      settings.HealthProbeTimeout,
			Parallelism:       settings.HealthParallelism,
			ManualMinInterval: settings.HealthManualMinInterval,
			ConnectedInterval: settings.HealthConnectedInterval,
			ReviewInterval:    settings.HealthReviewInterval,
		},
		Tunnels: tunnelOptions(tunnels, registrations, settings),
	}, sources...)
}

// tunnelOptions runs the census of agent tunnels per gateway replica
// at the health retry interval, at least 5s (catalogconfig's
// TunnelCensusInterval): it is how soon an agent that came back or left is
// noticed and its cluster checked. The registry client, when it can, clears
// the stale upgrade marks the census finds.
func tunnelOptions(source catalog.TunnelCensusSource, registrations registry.RegistrationSource, settings *catalogconfig.Config) catalog.TunnelOptions {
	options := catalog.TunnelOptions{Source: source, Interval: settings.TunnelCensusInterval()}
	if marks, ok := registrations.(catalog.UpgradeMarkClearer); ok {
		options.Marks = marks
	}
	return options
}

// tunnelCensusSource counts the live agent tunnels per gateway replica;
// nil without SCOUT_AGENT_REGISTRY_REPLICAS_ADDRESS. The nil is returned as an
// untyped interface on purpose: a typed nil would read as an enabled census.
func tunnelCensusSource(enrollment agentconfig.AgentEnrollmentConfig) (catalog.TunnelCensusSource, error) {
	if enrollment.RegistryReplicasAddress == "" {
		return nil, nil
	}
	census, err := registry.NewLiveTunnelCensus(enrollment)
	if err != nil {
		return nil, err
	}
	return census, nil
}

// registerClusterCatalog runs the catalog in every leadership epoch.
func registerClusterCatalog(runner leaderRunner, clusterCatalog *catalog.Catalog, restartDelay time.Duration, log *logpkg.Logger) {
	runner.RunWhenLeader(clusterCatalogConsumer, func(ctx context.Context) {
		runClusterCatalogEpoch(ctx, clusterCatalog, restartDelay, log)
	})
}

// runClusterCatalogEpoch serves one epoch and returns when ctx (the epoch) is
// cancelled. Catalog.Run returns early only when a source broke its contract
// by stopping while the epoch was live; the catalog is then restarted — from
// an empty view, exactly like an epoch start — after restartDelay (the
// registry backoff ceiling), so a persistently broken source is loud in the
// log but never a hot loop. Between the failure and the restart reads answer
// Unavailable (not running), never a stale list.
func runClusterCatalogEpoch(ctx context.Context, clusterCatalog *catalog.Catalog, restartDelay time.Duration, log *logpkg.Logger) {
	for {
		err := clusterCatalog.Run(ctx)
		if ctx.Err() != nil {
			return
		}
		fields := map[string]any{"restart_in": restartDelay.String()}
		if err != nil {
			fields["error"] = err.Error()
		}
		log.TypedWithFields(logpkg.LogTypeSystem, fields).Error("Cluster catalog stopped inside the leadership epoch; restarting")
		timer := time.NewTimer(restartDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// registryClientOptions translates the catalog settings into registry client
// transport options: the receive limit always (default 16 MiB, the gateway
// maximum), keepalive only when enabled. registry.NewClient re-validates both.
func registryClientOptions(cfg *catalogconfig.Config) []registry.ClientOption {
	options := []registry.ClientOption{registry.WithMaxReceiveMessageBytes(cfg.RegistryClientMaxReceiveMessageBytes)}
	if cfg.RegistryClientKeepaliveEnabled() {
		options = append(options, registry.WithKeepalive(cfg.RegistryClientKeepaliveTime, cfg.RegistryClientKeepaliveTimeout))
	}
	return options
}
