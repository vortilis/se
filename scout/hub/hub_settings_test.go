// hub_settings_test.go pins how a hub process loads the catalog's, the
// visibility policy's and leader election's settings: malformed catalog and
// visibility values are refused everywhere, out-of-range ones only in VorPilot
// Server's standalone Scout, leader election is lenient, Prepare refuses an
// invalid one and passes the loaded values on, and the agent discovery timing
// reaches ClusterManager.
package hub

import (
	"strings"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/catalogconfig"
	"vortilis.com/vorpilot/internal/enterprise/impersonationconfig"
	"vortilis.com/vorpilot/internal/enterprise/leaderconfig"
	"vortilis.com/vorpilot/internal/enterprise/visibilityconfig"
)

func envOf(values map[string]string) config.EnvSource {
	return func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}
}

func TestLoadHubSettings_Defaults(t *testing.T) {
	hub, err := loadHubSettings(enrollmentConfig(), envOf(nil))
	if err != nil {
		t.Fatal(err)
	}
	if hub.catalog != *catalogconfig.Default() || hub.visibility != *visibilityconfig.Default() || hub.leadership != *leaderconfig.Default() {
		t.Fatalf("an empty environment loaded %+v", hub)
	}
	if len(hub.adminVars) != 3 || hub.adminVars[0].Var.Name != "SCOUT_CATALOG_HEALTH_INTERVAL" {
		t.Fatalf("the catalog's Admins area rows = %+v", hub.adminVars)
	}
}

// The catalog and the visibility policy run in every standalone Scout of
// VorPilot Server, so their settings are validated there; a config that runs
// neither (embedded, Server CE) only refuses a malformed value. Prepare never
// gets this far for Desktop (embedded) or for Server CE in a cluster
// (refuseServerCE); this pins the predicate itself.
func TestLoadHubSettings_ValidatedInTheStandaloneScoutOfServerOnly(t *testing.T) {
	outOfRange := map[string]map[string]string{
		"invalid catalog config":            {"SCOUT_CATALOG_READY_TIMEOUT": "10s"},
		"invalid cluster visibility config": {"SCOUT_CLUSTER_VISIBILITY_WRITE_TIMEOUT": "6s"},
	}
	for want, env := range outOfRange {
		if _, err := loadHubSettings(enrollmentConfig(), envOf(env)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Server, %v: err = %v, want %s", env, err, want)
		}
		for name, mutate := range map[string]func(*config.Config){
			"embedded":  func(c *config.Config) { c.Embedded = true },
			"Server CE": func(c *config.Config) { c.LicensingRequired = false },
		} {
			cfg := enrollmentConfig()
			mutate(cfg)
			if _, err := loadHubSettings(cfg, envOf(env)); err != nil {
				t.Errorf("%s, %v: an out-of-range value must stay inert: %v", name, env, err)
			}
		}
	}
	ce := enrollmentConfig()
	ce.LicensingRequired = false
	for want, env := range map[string]map[string]string{
		"SCOUT_CATALOG_DELTA_BUFFER_SIZE":          {"SCOUT_CATALOG_DELTA_BUFFER_SIZE": "big"},
		"SCOUT_CLUSTER_VISIBILITY_WATCH_RETRY_MIN": {"SCOUT_CLUSTER_VISIBILITY_WATCH_RETRY_MIN": "soon"},
	} {
		if _, err := loadHubSettings(ce, envOf(env)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("a malformed %s must be refused everywhere: %v", want, err)
		}
	}
}

func TestLoadHubSettings_LeaderElectionIsLenient(t *testing.T) {
	hub, err := loadHubSettings(enrollmentConfig(), envOf(map[string]string{
		"SCOUT_LEADER_LEASE_DURATION": "30s", "SCOUT_LEADER_RETRY_PERIOD": "often",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if hub.leadership.LeaseDuration != 30*time.Second || hub.leadership.RetryPeriod != leaderconfig.Default().RetryPeriod {
		t.Fatalf("leader election = %+v", hub.leadership)
	}
}

// Prepare reads the process environment; an invalid catalog value stops
// VorPilot Server's Scout before anything is allocated, and the loaded values
// reach the instance.
func TestPrepare_LoadsHubSettings(t *testing.T) {
	t.Setenv("SCOUT_CATALOG_READY_TIMEOUT", "10s")
	if got, err := (Extension{}).Prepare(app.PrepareDeps{Config: enrollmentConfig(), Log: quietLogger(t)}); err == nil ||
		!strings.Contains(err.Error(), "invalid catalog config") {
		if got != nil {
			got.Release()
		}
		t.Fatalf("Prepare with an invalid catalog value: err = %v", err)
	}
	t.Setenv("SCOUT_CATALOG_READY_TIMEOUT", "4s")
	got, err := (Extension{}).Prepare(app.PrepareDeps{Config: enrollmentConfig(), Log: quietLogger(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer got.Release()
	in := got.(*instance)
	if in.hub == nil || in.hub.catalog.ReadyTimeout != 4*time.Second {
		t.Fatalf("instance hub settings = %+v", in.hub)
	}
	var names []string
	for _, row := range in.adminVariables() {
		names = append(names, row.Var.Name)
	}
	if !strings.Contains(strings.Join(names, ","), "SCOUT_CATALOG_HEALTH_INTERVAL") {
		t.Fatalf("the instance does not show the catalog's rows: %v", names)
	}
}

// The agent discovery timing reaches ClusterManager; a timing ClusterManager
// refuses is an error, never ignored. (A call after the resolver runs is
// refused too: the core's TestConfigureRemoteDiscovery_BeforeFirstUseOnly.)
func TestConfigureRemoteDiscovery_ReachesClusterManager(t *testing.T) {
	log := quietLogger(t)
	cm := newTestClusterManager(t, log, enrollmentConfig())
	discovery := agentconfig.DefaultDiscoveryConfig()
	discovery.MaxAge = 3 * time.Minute
	if err := configureAgentDiscovery(cm, discovery); err != nil {
		t.Fatal(err)
	}
	if err := configureAgentDiscovery(nil, discovery); err != nil {
		t.Fatalf("no ClusterManager, nothing to configure: %v", err)
	}
	discovery.MaxAge = 0
	if err := configureAgentDiscovery(cm, discovery); err == nil {
		t.Fatal("a non-positive timing must be refused")
	}
}

// Wire hands the agents' discovery timing to the App's ClusterManager before
// anything is wired: a timing ClusterManager refuses fails Wire with that
// error (a Wire that skipped the call would succeed).
func TestWire_HandsTheDiscoveryTimingToClusterManager(t *testing.T) {
	log := quietLogger(t)
	cfg := enrollmentConfig()
	agents := testAgents(*agentconfig.DefaultAgentEnrollmentConfig())
	agents.settings.Discovery.MaxAge = 0
	_, err := (&instance{
		auth: &authParts{log: log}, hub: testHub(), kubeAccess: defaultKubeAccess(), agents: agents, impersonation: impersonationconfig.Default(),
	}).Wire(app.Wiring{
		Config: cfg, ClusterManager: newTestClusterManager(t, log, cfg), ExposeConfig: func(string, string) error { return nil }, Log: log,
	})
	if err == nil || !strings.Contains(err.Error(), "configure agent discovery") {
		t.Fatalf("Wire with a refused discovery timing: err = %v", err)
	}
}
