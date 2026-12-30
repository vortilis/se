// config_test.go tests impersonation's settings: how the
// group prefix and informer identity are parsed, and the Admins area rows —
// both variables shown, passing the registry's rules, resolved against the
// environment (a prefix that looks like an address hidden).
package impersonationconfig

import (
	"slices"
	"testing"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
)

func mapEnv(values map[string]string) config.EnvSource {
	return func(key string) (string, bool) {
		v, ok := values[key]
		return v, ok
	}
}

func TestLoad_GroupPrefix(t *testing.T) {
	cases := map[string]struct {
		env  map[string]string
		want string
	}{
		"unset keeps the default":                     {nil, DefaultGroupPrefix},
		"empty disables it":                           {map[string]string{"SCOUT_IMPERSONATE_GROUP_PREFIX": ""}, ""},
		"own value, trimmed":                          {map[string]string{"SCOUT_IMPERSONATE_GROUP_PREFIX": " oidc: "}, "oidc:"},
		"a reserved prefix falls back to the default": {map[string]string{"SCOUT_IMPERSONATE_GROUP_PREFIX": "system:"}, DefaultGroupPrefix},
	}
	for name, tc := range cases {
		if got := Load(mapEnv(tc.env)).GroupPrefix; got != tc.want {
			t.Errorf("%s: prefix = %q, want %q", name, got, tc.want)
		}
	}
}

func TestLoad_InformerIdentity(t *testing.T) {
	for raw, want := range map[string]bool{"": false, "relevant": false, "token": true, " Token ": true, "bogus": false} {
		if got := Load(mapEnv(map[string]string{"SCOUT_INFORMER_IDENTITY": raw})).TokenIdentity; got != want {
			t.Errorf("SCOUT_INFORMER_IDENTITY=%q: token identity = %v, want %v", raw, got, want)
		}
	}
	if Load(mapEnv(nil)).TokenIdentity {
		t.Error("unset: token identity on, want relevant")
	}
}

func TestAdminVars_ShownPassTheRulesAndResolve(t *testing.T) {
	names := func(rows []adminvars.Row) []string {
		var out []string
		for _, row := range rows {
			out = append(out, row.Var.Name)
		}
		return out
	}
	rows := Default().AdminVariables(mapEnv(nil))
	if got := names(rows); !slices.Equal(got, []string{"SCOUT_INFORMER_IDENTITY", "SCOUT_IMPERSONATE_GROUP_PREFIX"}) {
		t.Fatalf("shown = %v, want both variables Load reads", got)
	}
	if err := adminvars.Check(rows); err != nil {
		t.Fatalf("the registry refuses the rows: %v", err)
	}
	cases := []struct {
		name, raw, value      string
		inEnvironment, adjust bool
	}{
		{"SCOUT_INFORMER_IDENTITY", " Token ", "token", true, false},
		{"SCOUT_INFORMER_IDENTITY", "bogus", "relevant", true, true},
		{"SCOUT_IMPERSONATE_GROUP_PREFIX", "", "", true, false},
		{"SCOUT_IMPERSONATE_GROUP_PREFIX", " vp: ", "vp:", true, false},
		// system: is Kubernetes' own: the loader puts the default prefix back.
		{"SCOUT_IMPERSONATE_GROUP_PREFIX", "system:", DefaultGroupPrefix, true, true},
		{"SCOUT_IMPERSONATE_GROUP_PREFIX", "https://user:pw@idp/x", adminvars.Hidden, true, false},
	}
	for _, tc := range cases {
		env := mapEnv(map[string]string{tc.name: tc.raw})
		var got *adminvars.Row
		for _, row := range Load(env).AdminVariables(env) {
			if row.Var.Name == tc.name {
				got = &row
				break
			}
		}
		if got == nil {
			t.Fatalf("%s is not shown", tc.name)
		}
		if got.Value != tc.value || got.InEnvironment != tc.inEnvironment || got.Adjusted != tc.adjust {
			t.Errorf("%s=%q: value %q in env %v adjusted %v, want %q %v %v",
				tc.name, tc.raw, got.Value, got.InEnvironment, got.Adjusted, tc.value, tc.inEnvironment, tc.adjust)
		}
	}
}
