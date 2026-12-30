// settings_test.go guards what a hub process loads: malformed values are refused
// everywhere, the role's own checks run for the role only, agent enrollment
// needs VorPilot Server (SCOUT_LICENSING_REQUIRED), the tunnel gateway's control
// capacity is checked; and the Admins area rows: every SCOUT_AGENT_* and
// SCOUT_GATEWAY_* LoadSettings reads is shown or hidden on purpose, the shown
// rows pass the registry's rules and merge as a group of their own before the
// core's last group.
package agentconfig

import (
	"slices"
	"strings"
	"testing"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
)

func settingsEnv(values map[string]string) config.EnvSource {
	return func(key string) (string, bool) {
		v, ok := values[key]
		return v, ok
	}
}

// serverScout is a process of VorPilot Server, with a license key or without.
func serverScout(role config.ProcessRole) *config.Config {
	return &config.Config{ProcessRole: role, LicensingRequired: true}
}

func TestLoadSettings_DefaultsEverywhere(t *testing.T) {
	for _, core := range []*config.Config{serverScout(""), serverScout(config.ProcessRoleDefault), {}, {Embedded: true}} {
		settings, err := LoadSettings(core, settingsEnv(nil))
		if err != nil {
			t.Fatalf("%+v: defaults refused: %v", core, err)
		}
		if settings.Enrollment.Enabled || settings.Gateway.Tunnel.Enabled {
			t.Fatalf("defaults turn something on: %+v", settings)
		}
	}
	if _, err := LoadSettings(nil, settingsEnv(nil)); err == nil {
		t.Fatal("no Scout configuration accepted")
	}
}

func TestLoadSettings_MalformedRefusedEverywhere(t *testing.T) {
	for key, value := range map[string]string{
		"SCOUT_AGENT_ENROLLMENT_ENABLED":  "maybe",
		"SCOUT_GATEWAY_MAX_LIVE_CLUSTERS": "many",
	} {
		if _, err := LoadSettings(&config.Config{}, settingsEnv(map[string]string{key: value})); err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s=%q: err = %v", key, value, err)
		}
	}
}

func TestLoadSettings_EnrollmentNeedsTheStandaloneScoutOfServer(t *testing.T) {
	on := settingsEnv(map[string]string{
		"SCOUT_AGENT_ENROLLMENT_ENABLED": "true", "SCOUT_AGENT_REGISTRY_ADDRESS": "registry:50053",
		"SCOUT_AGENT_REGISTRY_SERVER_NAME": "registry.vorp-system.svc",
	})
	if _, err := LoadSettings(serverScout(""), on); err != nil {
		t.Fatalf("VorPilot Server's main Scout refused: %v", err)
	}
	if _, err := LoadSettings(&config.Config{}, on); err == nil || !strings.Contains(err.Error(), "SCOUT_LICENSING_REQUIRED") {
		t.Fatalf("Server CE: err = %v", err)
	}
	if _, err := LoadSettings(&config.Config{Embedded: true, LicensingRequired: true}, on); err == nil ||
		!strings.Contains(err.Error(), "embedded") {
		t.Fatalf("embedded: err = %v", err)
	}
}

func TestLoadSettings_TunnelGatewayChecksItsOwnEndpointsAndCapacity(t *testing.T) {
	gateway := serverScout(ProcessRoleTunnelGateway)
	if _, err := LoadSettings(gateway, settingsEnv(nil)); err == nil || !strings.Contains(err.Error(), "SCOUT_GATEWAY_REGISTRY_NAMESPACE") {
		t.Fatalf("gateway without a namespace: err = %v", err)
	}
	env := map[string]string{"POD_NAMESPACE": "vorp-system"}
	if _, err := LoadSettings(gateway, settingsEnv(env)); err != nil {
		t.Fatalf("gateway in its namespace refused: %v", err)
	}
	env["SCOUT_AGENT_ENROLLMENT_ENABLED"] = "true"
	env["SCOUT_AGENT_MAX_CONTROL_CONNECTIONS"] = "10"
	if _, err := LoadSettings(gateway, settingsEnv(env)); err == nil || !strings.Contains(err.Error(), "control capacity") {
		t.Fatalf("gateway below its control capacity: err = %v", err)
	}
	// The main Scout never checks the gateway's endpoints.
	if _, err := LoadSettings(serverScout(""), settingsEnv(map[string]string{"SCOUT_GATEWAY_REGISTRY_NAMESPACE": "Not A Label"})); err != nil {
		t.Fatalf("main Scout checked the gateway's namespace: %v", err)
	}
}

func TestIsTunnelGatewayRole(t *testing.T) {
	if !IsTunnelGatewayRole(&config.Config{ProcessRole: ProcessRoleTunnelGateway}) ||
		IsTunnelGatewayRole(&config.Config{ProcessRole: ProcessRoleRemoteAgent}) || IsTunnelGatewayRole(nil) {
		t.Fatal("IsTunnelGatewayRole answers for another role")
	}
}

func TestAdminVars_EveryReadVariableIsShownOrHidden(t *testing.T) {
	seen := map[string]bool{}
	if _, err := LoadSettings(&config.Config{}, func(key string) (string, bool) {
		seen[key] = true
		return "", false
	}); err != nil {
		t.Fatalf("LoadSettings(empty): %v", err)
	}
	where := map[string]string{}
	place := func(name, list string) {
		if prev, dup := where[name]; dup {
			t.Errorf("%s is in %s and in %s", name, prev, list)
		}
		where[name] = list
	}
	for _, row := range adminVars {
		place(row.v.Name, "shown")
	}
	for _, block := range adminVarsHidden {
		for _, name := range block.names {
			place(name, "hidden ("+block.reason+")")
		}
	}
	for name := range seen {
		if _, ok := where[name]; !ok {
			t.Errorf("%s is read but neither shown nor hidden: add it to admin_vars.go or admin_vars_hidden_test.go", name)
		}
		if strings.HasPrefix(name, "SCOUT_REMOTE_AGENT_") {
			t.Errorf("%s belongs to the agent's own settings, which a hub process never reads", name)
		}
	}
	for name := range where {
		if !seen[name] {
			t.Errorf("%s is listed but LoadSettings does not read it", name)
		}
	}
}

func TestAdminVars_PassTheRegistryRulesAndMergeBeforeTheLastGroup(t *testing.T) {
	rows := DefaultSettings().AdminVariables(settingsEnv(nil))
	if err := adminvars.Check(rows); err != nil {
		t.Fatal(err)
	}
	defaults, err := config.Defaults()
	if err != nil {
		t.Fatal(err)
	}
	merged, err := adminvars.Merge(adminvars.Core(settingsEnv(nil), defaults, defaults), rows)
	if err != nil {
		t.Fatalf("the registry refuses the rows: %v", err)
	}
	var names []string
	for _, v := range merged {
		names = append(names, v.Var.Name)
	}
	at := slices.Index(names, "SCOUT_AGENT_ENROLLMENT_ENABLED")
	if at < 1 || merged[at-1].Var.Group == AdminGroup || names[at+1] != "SCOUT_AGENT_ACCESS_WATCH_GRACE" ||
		names[at+2] != "SCOUT_AGENT_TUNNEL_CONNECT_TIMEOUT" || merged[at+3].Var.Group != adminvars.GroupLogs {
		t.Errorf("agent rows are not one group right before %q: %v", adminvars.GroupLogs, names)
	}
}

func TestAdminVars_ValueDefaultAndInEnvironment(t *testing.T) {
	env := settingsEnv(map[string]string{"SCOUT_AGENT_ACCESS_WATCH_GRACE": "1m"})
	settings, err := LoadSettings(&config.Config{}, env)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]adminvars.Row{}
	for _, v := range settings.AdminVariables(env) {
		byName[v.Var.Name] = v
	}
	grace := byName["SCOUT_AGENT_ACCESS_WATCH_GRACE"]
	if grace.Value != "1m0s" || grace.DefaultValue != "30s" || !grace.InEnvironment || grace.Adjusted {
		t.Errorf("SCOUT_AGENT_ACCESS_WATCH_GRACE = %+v", grace)
	}
	if enabled := byName["SCOUT_AGENT_ENROLLMENT_ENABLED"]; enabled.Value != "false" || enabled.InEnvironment {
		t.Errorf("SCOUT_AGENT_ENROLLMENT_ENABLED = %+v", enabled)
	}
}
