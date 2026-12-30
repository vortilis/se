// config_test.go tests the UserGroups settings: off by default, parsed
// strictly, the durations within their bounds, and the Admins area rows —
// shown, passing the registry's rules, merged into the core's "Access and
// sign-in" group and resolved against the environment.
package usergroupsconfig

import (
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
)

func mapEnv(values map[string]string) config.EnvSource {
	return func(key string) (string, bool) {
		v, ok := values[key]
		return v, ok
	}
}

func TestLoad_DurationsWithinTheirBounds(t *testing.T) {
	cfg, err := Load(mapEnv(nil))
	if err != nil || cfg.SyncTimeout != 20*time.Second || cfg.StatusResync != 10*time.Minute || cfg.WriteTimeout != 5*time.Second {
		t.Fatalf("defaults = %+v, %v", cfg, err)
	}
	if cfg, err = Load(mapEnv(map[string]string{"SCOUT_USER_GROUPS_SYNC_TIMEOUT": "45s"})); err != nil || cfg.SyncTimeout != 45*time.Second {
		t.Fatalf("45s = %+v, %v", cfg, err)
	}
	for key, value := range map[string]string{
		"SCOUT_USER_GROUPS_SYNC_TIMEOUT":  "3m",
		"SCOUT_USER_GROUPS_STATUS_RESYNC": "30s",
		"SCOUT_USER_GROUPS_WRITE_TIMEOUT": "0s",
	} {
		if _, err := Load(mapEnv(map[string]string{key: value})); err == nil {
			t.Errorf("%s=%s was accepted", key, value)
		}
	}
}

func TestLoad_OffByDefaultAndStrict(t *testing.T) {
	cfg, err := Load(mapEnv(nil))
	if err != nil || cfg.Enabled {
		t.Fatalf("default = %+v, %v", cfg, err)
	}
	if cfg, err = Load(mapEnv(map[string]string{"SCOUT_USER_GROUPS_ENABLED": "true"})); err != nil || !cfg.Enabled {
		t.Fatalf("true = %+v, %v", cfg, err)
	}
	if _, err := Load(mapEnv(map[string]string{"SCOUT_USER_GROUPS_ENABLED": "sometimes"})); err == nil {
		t.Fatal("a malformed value was accepted")
	}
}

func TestAdminVariables_ShownInTheAccessGroup(t *testing.T) {
	env := mapEnv(map[string]string{"SCOUT_USER_GROUPS_ENABLED": "true"})
	cfg, err := Load(env)
	if err != nil {
		t.Fatal(err)
	}
	rows := cfg.AdminVariables(env)
	if err := adminvars.Check(rows); err != nil {
		t.Fatal(err)
	}
	defaults, err := config.Defaults()
	if err != nil {
		t.Fatal(err)
	}
	merged, err := adminvars.Merge(adminvars.Core(mapEnv(nil), defaults, defaults), rows)
	if err != nil {
		t.Fatalf("the registry refuses the row: %v", err)
	}
	for i, row := range merged {
		if row.Var.Name != "SCOUT_USER_GROUPS_ENABLED" {
			continue
		}
		if row.Var.Group != adminvars.GroupAccess || merged[i-1].Var.Group != adminvars.GroupAccess {
			t.Fatalf("the row is not in %q: after %q", adminvars.GroupAccess, merged[i-1].Var.Name)
		}
		if row.Value != "true" || row.DefaultValue != "false" || !row.InEnvironment {
			t.Fatalf("row = %+v", row)
		}
		return
	}
	t.Fatal("the row is not merged")
}
