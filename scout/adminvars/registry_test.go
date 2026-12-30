// registry_test.go guards the Admins area registry: every variable the core's
// config.Load reads is shown or hidden on purpose, a shown one can never carry
// a secret or an address, the rules refuse broken rows, the merge places rows
// after their group, and value / default / in-environment / adjusted are
// worked out the way the loaders read the environment.
package adminvars

import (
	"slices"
	"strings"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/config"
)

func mapEnv(values map[string]string) config.EnvSource {
	return func(key string) (string, bool) {
		v, ok := values[key]
		return v, ok
	}
}

var emptyEnv = mapEnv(nil)

func recordedLoadNames(t *testing.T) []string {
	t.Helper()
	seen := map[string]bool{}
	if _, err := config.LoadFrom(func(key string) (string, bool) {
		seen[key] = true
		return "", false
	}); err != nil {
		t.Fatalf("config.LoadFrom(empty): %v", err)
	}
	var names []string
	for name := range seen {
		if strings.HasPrefix(name, "SCOUT_") {
			names = append(names, name)
		}
	}
	return names
}

func coreDefaults(t *testing.T) *config.Config {
	t.Helper()
	defaults, err := config.Defaults()
	if err != nil {
		t.Fatalf("config.Defaults must validate: %v", err)
	}
	return defaults
}

func TestCoreVars_EveryReadVariableIsShownOrHidden(t *testing.T) {
	where := map[string]string{}
	place := func(name, list string) {
		if prev, dup := where[name]; dup {
			t.Errorf("%s is in %s and in %s", name, prev, list)
		}
		where[name] = list
	}
	for _, v := range coreVars {
		place(v.Name, "shown")
	}
	for _, block := range coreVarsHidden {
		for _, name := range block.names {
			place(name, "hidden ("+block.reason+")")
		}
	}

	read := append(recordedLoadNames(t), coreVarsReadOutsideLoad...)
	for _, name := range read {
		if _, ok := where[name]; !ok {
			t.Errorf("%s is read but neither shown nor hidden: add it to core_rows.go or core_rows_hidden_test.go", name)
		}
	}
	for name := range where {
		if !slices.Contains(read, name) {
			t.Errorf("%s is listed but nothing reads it", name)
		}
	}
	for _, name := range coreVarsReadOutsideLoad {
		if where[name] == "shown" {
			t.Errorf("%s is read outside Load and cannot be shown", name)
		}
	}
}

// The core's rows obey the rules the sections' rows are merged under.
func TestCoreVars_CannotCarrySecretsOrAddresses(t *testing.T) {
	defaults := coreDefaults(t)
	if err := Check(Core(emptyEnv, defaults, defaults)); err != nil {
		t.Error(err)
	}
}

// The core's rows name only the core's groups, each group in one run, in
// display order, with Logs and metrics last (the sections' own groups go
// before it).
func TestCoreVars_FollowTheGroupOrder(t *testing.T) {
	at := 0
	for _, v := range coreVars {
		for at < len(coreGroups) && coreGroups[at] != v.Group {
			at++
		}
		if at == len(coreGroups) {
			t.Fatalf("%s: group %q is unknown or out of order", v.Name, v.Group)
		}
	}
	if last := coreVars[len(coreVars)-1].Group; last != GroupLogs {
		t.Errorf("last group = %q, want %q", last, GroupLogs)
	}
}

func TestCheck_RefusesBrokenRows(t *testing.T) {
	good := Var{Name: "SCOUT_EXTENSION_MAX_REMOTE_SESSIONS", Group: GroupSessions, Kind: Int, Description: "Plain."}
	if err := Check([]Row{{Var: good, Value: "256", DefaultValue: "256"}}); err != nil {
		t.Fatalf("good row refused: %v", err)
	}
	broken := map[string]func(*Row){
		"secret name":         func(r *Row) { r.Var.Name = "SCOUT_EXTENSION_AUTHORITY_TOKEN_FILE" },
		"address name":        func(r *Row) { r.Var.Name = "SCOUT_EXTENSION_PUBLIC_SERVER_ADDRESS" },
		"token name":          func(r *Row) { r.Var.Name = "SCOUT_EXTENSION_TOKEN" },
		"unknown kind":        func(r *Row) { r.Var.Kind = "string" },
		"allowed on int":      func(r *Row) { r.Var.Allowed = []string{"1"} },
		"enum default":        func(r *Row) { r.Var.Kind, r.Var.Allowed = Enum, []string{"a"} },
		"address default":     func(r *Row) { r.DefaultValue = "grpc://localhost:50051" },
		"free identifier":     func(r *Row) { r.Var.Kind = Identifier },
		"no group":            func(r *Row) { r.Var.Group = " " },
		"group with a number": func(r *Row) { r.Var.Group = "Clusters #1" },
		"group spaces":        func(r *Row) { r.Var.Group = " " + GroupClusters },
		"core group case":     func(r *Row) { r.Var.Group = "sessions, Port-forward and files" },
		"no description":      func(r *Row) { r.Var.Description = " " },
		"text with a number":  func(r *Row) { r.Var.Description = "See #1." },
	}
	for name, edit := range broken {
		row := Row{Var: good, Value: "256", DefaultValue: "256"}
		edit(&row)
		if err := Check([]Row{row}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMerge_PlacesRowsAfterTheirGroup(t *testing.T) {
	row := func(name, group string) Row {
		return Row{Var: Var{Name: name, Group: group, Kind: Int, Description: "Plain."}}
	}
	core := []Row{row("SCOUT_A", GroupClusters), row("SCOUT_B", GroupSessions), row("SCOUT_C", GroupLogs)}
	merged, err := Merge(core, []Row{row("SCOUT_X", GroupSessions), row("SCOUT_Y", GroupSessions)})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, v := range merged {
		names = append(names, v.Var.Name)
	}
	if want := []string{"SCOUT_A", "SCOUT_B", "SCOUT_X", "SCOUT_Y", "SCOUT_C"}; !slices.Equal(names, want) {
		t.Errorf("merged = %v, want %v", names, want)
	}
	if core[2].Var.Name != "SCOUT_C" {
		t.Error("the core's slice was modified")
	}
	if _, err := Merge(core, []Row{row("SCOUT_B", GroupSessions)}); err == nil {
		t.Error("a name the core shows was accepted")
	}
	if _, err := Merge(core, []Row{row("SCOUT_X", "")}); err == nil {
		t.Error("a row breaking the rules was accepted")
	}
	// The sections' own groups go before the core's last one, in the order
	// extra brings them, each group in one run.
	merged, err = Merge(core, []Row{
		row("SCOUT_P", "Own one"), row("SCOUT_Q", "Own two"), row("SCOUT_R", "Own one"), row("SCOUT_S", GroupLogs),
	})
	if err != nil {
		t.Fatal(err)
	}
	names = names[:0]
	for _, v := range merged {
		names = append(names, v.Var.Name)
	}
	if want := []string{"SCOUT_A", "SCOUT_B", "SCOUT_P", "SCOUT_R", "SCOUT_Q", "SCOUT_C", "SCOUT_S"}; !slices.Equal(names, want) {
		t.Errorf("merged = %v, want %v", names, want)
	}
	if merged, err := Merge(nil, []Row{row("SCOUT_P", "Own one")}); err != nil || len(merged) != 1 {
		t.Errorf("merge into no rows = %v, %v", merged, err)
	}
	claim := Row{
		Var:   Var{Name: "SCOUT_X_CLAIM", Group: GroupAccess, Kind: Identifier, Description: "Plain."},
		Value: "https://user:pw@idp.example.com/groups",
	}
	merged, err = Merge(core, []Row{claim})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range merged {
		if v.Var.Name == "SCOUT_X_CLAIM" && v.Value != Hidden {
			t.Errorf("a credential in a hand-built identifier row is shown: %q", v.Value)
		}
	}
}

func TestNewRow_InEnvironmentAndAdjusted(t *testing.T) {
	v := Var{Name: "SCOUT_EXTENSION_MAX_REMOTE_SESSIONS", Group: GroupSessions, Kind: Int, Description: "Plain."}
	env := mapEnv(map[string]string{"SCOUT_EXTENSION_MAX_REMOTE_SESSIONS": "+300"})
	got := NewRow(v, env, "300", "256")
	if got.Value != "300" || got.DefaultValue != "256" || !got.InEnvironment || got.Adjusted {
		t.Errorf("got %+v", got)
	}
	if got := NewRow(v, env, "256", "256"); !got.Adjusted {
		t.Error("a set value the section did not take is not adjusted")
	}
	if got := NewRow(v, emptyEnv, "256", ""); got.InEnvironment || got.DefaultValue != "" {
		t.Errorf("unset: got %+v", got)
	}
}

func TestIdentifier_HidesCredentialsAndAddresses(t *testing.T) {
	v := Var{Kind: Identifier}
	for _, value := range []string{"https://user:pw@idp.example.com/groups", "https://idp.example.com:8443/groups", "idp.local:5556", "me@example.com", "user:password"} {
		if got := v.display(value); got != Hidden {
			t.Errorf("display(%q) = %q, want hidden", value, got)
		}
	}
	for _, value := range []string{"vorpilot:", "oidc:", "groups", "https://example.com/groups", ""} {
		if got := v.display(value); got != value {
			t.Errorf("display(%q) = %q, want it shown", value, got)
		}
	}
}

func TestCoreVars_DefaultsMatchTheLoaders(t *testing.T) {
	defaults := coreDefaults(t)
	byName := map[string]Row{}
	for _, v := range Core(emptyEnv, defaults, defaults) {
		byName[v.Var.Name] = v
	}
	want := map[string]string{
		"SCOUT_ACCESS_SCOPE_REFRESH_TTL":    (5 * time.Minute).String(),
		"SCOUT_ACCESS_SCOPE_MAX_NAMESPACES": "50",
		"SCOUT_ACCESS_SCOPE_MAX_CANDIDATES": "500",
		"SCOUT_PERF_DETAIL":                 "false",
	}
	for name, value := range want {
		if got := byName[name].DefaultValue; got != value {
			t.Errorf("%s default = %q, want %q", name, got, value)
		}
	}
	important := 0
	for name, v := range byName {
		if v.InEnvironment || v.Adjusted {
			t.Errorf("%s: nothing is set in an empty environment", name)
		}
		if v.Var.Important {
			important++
		}
	}
	// Access scope (3); the sections mark their own (the informer identity is
	// impersonationconfig's).
	if important != 3 {
		t.Errorf("important variables = %d, want 3", important)
	}
}

func TestCoreVars_ValueInEnvironmentAndAdjusted(t *testing.T) {
	cases := []struct {
		name, raw     string
		value         string
		inEnvironment bool
		adjusted      bool
	}{
		{"SCOUT_ACCESS_SCOPE_MAX_NAMESPACES", "60", "60", true, false},
		{"SCOUT_ACCESS_SCOPE_MAX_NAMESPACES", "+60", "60", true, false},
		{"SCOUT_ACCESS_SCOPE_MAX_NAMESPACES", "sixty", "50", true, true},
		{"SCOUT_ACCESS_SCOPE_MAX_NAMESPACES", "0", "50", true, true},
		{"SCOUT_ACCESS_SCOPE_MAX_NAMESPACES", "", "50", false, false},
		{"SCOUT_ACCESS_SCOPE_REFRESH_TTL", "300s", "5m0s", true, false},
		{"SCOUT_INFORMER_COMPACT_CACHE", "1", "true", true, false},
	}
	for _, tc := range cases {
		env := mapEnv(map[string]string{tc.name: tc.raw})
		cfg, err := config.LoadFrom(env)
		if err != nil {
			t.Fatalf("%s=%q: config.LoadFrom: %v", tc.name, tc.raw, err)
		}
		var got *Row
		for _, v := range Core(env, cfg, nil) {
			if v.Var.Name == tc.name {
				got = &v
				break
			}
		}
		if got == nil {
			t.Fatalf("%s is not shown", tc.name)
		}
		if got.Value != tc.value || got.InEnvironment != tc.inEnvironment || got.Adjusted != tc.adjusted {
			t.Errorf("%s=%q: value %q in env %v adjusted %v, want %q %v %v",
				tc.name, tc.raw, got.Value, got.InEnvironment, got.Adjusted, tc.value, tc.inEnvironment, tc.adjusted)
		}
		if got.DefaultValue != "" {
			t.Errorf("%s: no defaults given, DefaultValue = %q", tc.name, got.DefaultValue)
		}
	}
}

func TestResponse_CarriesEveryField(t *testing.T) {
	rows := []Row{{
		Var:   Var{Name: "SCOUT_LOG_LEVEL", Group: GroupLogs, Kind: Enum, Allowed: []string{"INFO", "DEBUG"}, Important: true, Description: "Plain."},
		Value: "DEBUG", DefaultValue: "INFO", InEnvironment: true, Adjusted: true,
	}}
	resp := Response(rows, "scout-0")
	if resp.GetReplica() != "scout-0" || len(resp.GetVariables()) != 1 {
		t.Fatalf("response = %v", resp)
	}
	v := resp.GetVariables()[0]
	if v.GetName() != "SCOUT_LOG_LEVEL" || v.GetGroup() != GroupLogs || v.GetKind() != "enum" || !v.GetImportant() ||
		!slices.Equal(v.GetAllowedValues(), []string{"INFO", "DEBUG"}) || v.GetValue() != "DEBUG" || v.GetDefaultValue() != "INFO" ||
		!v.GetInEnvironment() || !v.GetAdjusted() || v.GetDescription() != "Plain." {
		t.Errorf("variable = %v", v)
	}
}
