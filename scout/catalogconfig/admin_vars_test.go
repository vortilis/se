// admin_vars_test.go guards the catalog's Admins area rows: every variable Load
// reads is shown or hidden on purpose, the shown rows pass the registry's
// rules and merge at the end of the core's "Clusters" group, and value /
// default / in-environment come out the way Load reads the environment.
package catalogconfig

import (
	"slices"
	"strings"
	"testing"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
)

func TestAdminVars_EveryReadVariableIsShownOrHidden(t *testing.T) {
	seen := map[string]bool{}
	if _, err := Load(func(key string) (string, bool) {
		seen[key] = true
		return "", false
	}); err != nil {
		t.Fatalf("Load(empty): %v", err)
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
		if !strings.HasPrefix(name, "SCOUT_CATALOG_") && !strings.HasPrefix(name, "SCOUT_AGENT_REGISTRY_") {
			t.Errorf("%s: catalogconfig reads only SCOUT_CATALOG_* and SCOUT_AGENT_REGISTRY_*", name)
		}
		if _, ok := where[name]; !ok {
			t.Errorf("%s is read but neither shown nor hidden: add it to admin_vars.go or admin_vars_hidden_test.go", name)
		}
	}
	for name := range where {
		if !seen[name] {
			t.Errorf("%s is listed but Load does not read it", name)
		}
	}
}

func TestAdminVars_PassTheRegistryRulesAndMergeAtTheEndOfClusters(t *testing.T) {
	rows := Default().AdminVariables(mapEnv(nil))
	if err := adminvars.Check(rows); err != nil {
		t.Fatal(err)
	}
	defaults, err := config.Defaults()
	if err != nil {
		t.Fatal(err)
	}
	merged, err := adminvars.Merge(adminvars.Core(mapEnv(nil), defaults, defaults), rows)
	if err != nil {
		t.Fatalf("the registry refuses the rows: %v", err)
	}
	names := make([]string, 0, len(merged))
	for _, v := range merged {
		names = append(names, v.Var.Name)
	}
	at := slices.Index(names, "SCOUT_CATALOG_HEALTH_INTERVAL")
	if at < 1 || merged[at-1].Var.Group != adminvars.GroupClusters ||
		names[at+1] != "SCOUT_CATALOG_HEALTH_CONNECTED_INTERVAL" || names[at+2] != "SCOUT_CATALOG_HEALTH_UNHEALTHY_AFTER" ||
		merged[at+3].Var.Group == adminvars.GroupClusters {
		t.Errorf("the health rows are not the last three of %q: %v", adminvars.GroupClusters, names)
	}
}

func TestAdminVars_ValueDefaultAndInEnvironment(t *testing.T) {
	env := mapEnv(map[string]string{"SCOUT_CATALOG_HEALTH_INTERVAL": "2m"})
	cfg, err := Load(env)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]adminvars.Row{}
	for _, v := range cfg.AdminVariables(env) {
		byName[v.Var.Name] = v
	}
	interval := byName["SCOUT_CATALOG_HEALTH_INTERVAL"]
	if interval.Value != "2m0s" || interval.DefaultValue != "1m0s" || !interval.InEnvironment {
		t.Errorf("SCOUT_CATALOG_HEALTH_INTERVAL = %+v", interval)
	}
	unhealthy := byName["SCOUT_CATALOG_HEALTH_UNHEALTHY_AFTER"]
	if unhealthy.Value != "1m0s" || unhealthy.DefaultValue != "1m0s" || unhealthy.InEnvironment {
		t.Errorf("SCOUT_CATALOG_HEALTH_UNHEALTHY_AFTER = %+v", unhealthy)
	}
}
