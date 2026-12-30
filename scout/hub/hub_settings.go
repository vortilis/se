// hub_settings.go loads the settings of the hub's own parts of a Scout process:
// the cluster catalog with its registry client (catalogconfig), the visibility
// policy store (visibilityconfig) and leader election (leaderconfig). Prepare
// reads them from the process environment before anything is allocated for the
// main Scout and scout-pf, and the kube-proxy process when it starts.
//
// A malformed catalog or visibility value stops every process that loads them
// (the main Scout, scout-pf, the kube-proxy), an out-of-range one only where
// these parts can run (catalogconfig.Applies). The tunnel gateway and the agent
// do not read them. Leader election's timings are read leniently and clamped.
// The catalog's health rows go to the Admins area through the instance.
package hub

import (
	"fmt"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/catalogconfig"
	"vortilis.com/vorpilot/internal/enterprise/leaderconfig"
	"vortilis.com/vorpilot/internal/enterprise/visibilityconfig"
	"vortilis.com/vorpilot/internal/kubernetes"
)

// hubSettings are the settings Prepare (or the kube-proxy process) loaded,
// with the catalog's Admins area rows.
type hubSettings struct {
	catalog    catalogconfig.Config
	visibility visibilityconfig.Config
	leadership leaderconfig.Config
	adminVars  []adminvars.Row
}

// loadHubSettings reads the catalog's, the visibility policy's and leader
// election's settings from env and validates the first two where they apply
// to cfg's process.
func loadHubSettings(cfg *config.Config, env config.EnvSource) (*hubSettings, error) {
	catalog, err := catalogconfig.Load(env)
	if err != nil {
		return nil, fmt.Errorf("invalid catalog config: %w", err)
	}
	visibility, err := visibilityconfig.Load(env)
	if err != nil {
		return nil, fmt.Errorf("invalid cluster visibility config: %w", err)
	}
	if catalogconfig.Applies(cfg) {
		if err := catalog.Validate(); err != nil {
			return nil, fmt.Errorf("invalid catalog config: %w", err)
		}
		if err := visibility.Validate(); err != nil {
			return nil, fmt.Errorf("invalid cluster visibility config: %w", err)
		}
	}
	return &hubSettings{
		catalog: *catalog, visibility: *visibility, leadership: *leaderconfig.Load(env),
		adminVars: catalog.AdminVariables(env),
	}, nil
}

// configureAgentDiscovery hands the agent-cluster discovery timing to the
// process's ClusterManager before it serves (nil: nothing to configure).
func configureAgentDiscovery(clusterManager *kubernetes.ClusterManager, discovery agentconfig.DiscoveryConfig) error {
	if clusterManager == nil {
		return nil
	}
	if err := clusterManager.ConfigureRemoteDiscovery(kubernetes.RemoteDiscoveryTiming{
		MissRefreshInterval: discovery.MissRefreshInterval, MaxAge: discovery.MaxAge, IdleTTL: discovery.IdleTTL,
	}); err != nil {
		return fmt.Errorf("configure agent discovery: %w", err)
	}
	return nil
}
