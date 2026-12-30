// admin_vars_test.go guards hub port-forward's Admins area rows: every
// SCOUT_PF_* Load reads is shown or hidden on purpose, the shown rows pass the
// registry's rules and merge into it, and value / default / in-environment
// / adjusted come out the way Load reads the environment.
package pfconfig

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
		if !strings.HasPrefix(name, "SCOUT_PF_") {
			t.Errorf("%s: pfconfig reads only SCOUT_PF_*", name)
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

func TestAdminVars_PassTheRegistryRulesAndMerge(t *testing.T) {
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
	var names []string
	for _, v := range merged {
		names = append(names, v.Var.Name)
	}
	at := slices.Index(names, "SCOUT_PF_MAX_SESSIONS_PER_OWNER")
	if at < 1 || merged[at-1].Var.Group != adminvars.GroupSessions || names[at+1] != "SCOUT_PF_MAX_REMOTE_SESSIONS" {
		t.Errorf("port-forward rows are not at the end of their group: %v", names)
	}
}

func TestAdminVars_ValueDefaultAndAdjusted(t *testing.T) {
	env := mapEnv(map[string]string{"SCOUT_PF_MAX_REMOTE_SESSIONS": "512", "SCOUT_PF_MAX_SESSIONS_PER_OWNER": ""})
	cfg, err := Load(env)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]adminvars.Row{}
	for _, v := range cfg.AdminVariables(env) {
		byName[v.Var.Name] = v
	}
	remote := byName["SCOUT_PF_MAX_REMOTE_SESSIONS"]
	if remote.Value != "512" || remote.DefaultValue != "256" || !remote.InEnvironment || remote.Adjusted {
		t.Errorf("SCOUT_PF_MAX_REMOTE_SESSIONS = %+v", remote)
	}
	owner := byName["SCOUT_PF_MAX_SESSIONS_PER_OWNER"]
	if owner.Value != "16" || owner.DefaultValue != "16" || owner.InEnvironment {
		t.Errorf("SCOUT_PF_MAX_SESSIONS_PER_OWNER = %+v", owner)
	}
}
