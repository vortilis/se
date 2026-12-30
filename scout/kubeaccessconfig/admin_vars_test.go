// admin_vars_test.go guards kubectl access's Admins area rows: every
// SCOUT_KUBE_ACCESS_* Load reads is shown or hidden on purpose, the shown rows
// pass the registry's rules and merge into it as a group of their own before
// the core's last group, and value / default / in-environment / adjusted come
// out the way Load reads the environment.
package kubeaccessconfig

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
		if !strings.HasPrefix(name, "SCOUT_KUBE_ACCESS_") {
			t.Errorf("%s: kubeaccessconfig reads only SCOUT_KUBE_ACCESS_*", name)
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

func TestAdminVars_PassTheRegistryRulesAndMergeBeforeTheLastGroup(t *testing.T) {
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
	at := slices.Index(names, "SCOUT_KUBE_ACCESS_MAX_REQUESTS_PER_USER")
	if at < 1 || merged[at-1].Var.Group == AdminGroup || merged[at-1].Var.Group == adminvars.GroupLogs ||
		names[at+1] != "SCOUT_KUBE_ACCESS_MAX_STREAMS_PER_USER" || names[at+2] != "SCOUT_KUBE_ACCESS_MAX_STREAMS" ||
		merged[at+3].Var.Group != adminvars.GroupLogs {
		t.Errorf("kubectl rows are not one group right before %q: %v", adminvars.GroupLogs, names)
	}
}

func TestAdminVars_ValueDefaultAndAdjusted(t *testing.T) {
	env := mapEnv(map[string]string{"SCOUT_KUBE_ACCESS_MAX_STREAMS": "4096", "SCOUT_KUBE_ACCESS_MAX_REQUESTS_PER_USER": ""})
	cfg, err := Load(env)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]adminvars.Row{}
	for _, v := range cfg.AdminVariables(env) {
		byName[v.Var.Name] = v
	}
	streams := byName["SCOUT_KUBE_ACCESS_MAX_STREAMS"]
	if streams.Value != "4096" || streams.DefaultValue != "2048" || !streams.InEnvironment || streams.Adjusted {
		t.Errorf("SCOUT_KUBE_ACCESS_MAX_STREAMS = %+v", streams)
	}
	requests := byName["SCOUT_KUBE_ACCESS_MAX_REQUESTS_PER_USER"]
	if requests.Value != "256" || requests.DefaultValue != "256" || requests.InEnvironment || !requests.Var.Important {
		t.Errorf("SCOUT_KUBE_ACCESS_MAX_REQUESTS_PER_USER = %+v", requests)
	}
}
