// caller_credential_test.go tests VorPilot Server's caller credential: the
// verified caller impersonated while the license is active, Impersonate
// replaced as a whole, the groups under the prefix with reserved system:
// names dropped, and one decision for all four consumers — the core's configs
// and informer keys through a real ClusterManager, the access registry's scope
// identity and kubectl access.
package impersonationconfig

import (
	"context"
	"slices"
	"testing"

	"k8s.io/client-go/rest"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/groupshash"
	"vortilis.com/vorpilot/internal/identity"
	"vortilis.com/vorpilot/internal/kubernetes"
)

func active() func() bool { return func() bool { return true } }

func TestCallerCredential_ForCallerReplacesImpersonateAsAWhole(t *testing.T) {
	credential := NewCallerCredential(active(), &Config{GroupPrefix: "vp:"}, nil)
	source := []string{"dev", "ops"}
	ctx := identity.ContextWithIdentity(context.Background(), "alice@example.com", source)
	kubeconfigGroups := []string{"kubeconfig-group"}
	original := rest.Config{
		Host: "https://k8s.example.com", BearerToken: "token",
		Impersonate: rest.ImpersonationConfig{
			UserName: "kubeconfig-as", UID: "uid-1", Groups: kubeconfigGroups,
			Extra: map[string][]string{"scopes": {"all"}},
		},
	}
	cfg := original
	key := credential.ForCaller(ctx, &cfg)
	if key == "" || key != groupshash.Hash(source) {
		t.Fatalf("key = %q, want the hash of the token's groups", key)
	}
	want := rest.ImpersonationConfig{UserName: "alice@example.com", Groups: []string{"vp:dev", "vp:ops"}}
	if cfg.Impersonate.UserName != want.UserName || cfg.Impersonate.UID != "" || cfg.Impersonate.Extra != nil ||
		!slices.Equal(cfg.Impersonate.Groups, want.Groups) {
		t.Fatalf("Impersonate = %+v, want %+v (the kubeconfig's as/uid/extra gone)", cfg.Impersonate, want)
	}
	if cfg.Host != original.Host || cfg.BearerToken != original.BearerToken {
		t.Fatal("ForCaller changed a field other than Impersonate")
	}
	if !slices.Equal(kubeconfigGroups, []string{"kubeconfig-group"}) || !slices.Equal(source, []string{"dev", "ops"}) {
		t.Fatalf("shared slices mutated: kubeconfig %q, context %q", kubeconfigGroups, source)
	}
}

func TestCallerCredential_ActsAsNobody(t *testing.T) {
	user := identity.ContextWithIdentity(context.Background(), "alice@example.com", []string{"dev"})
	for name, tc := range map[string]struct {
		credential *CallerCredential
		ctx        context.Context
	}{
		"no license":       {NewCallerCredential(nil, nil, nil), user},
		"inactive license": {NewCallerCredential(func() bool { return false }, nil, nil), user},
		"no user":          {NewCallerCredential(active(), nil, nil), context.Background()},
		"nil credential":   {nil, user},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := rest.Config{Impersonate: rest.ImpersonationConfig{UserName: "kubeconfig-as"}}
			if key := tc.credential.ForCaller(tc.ctx, &cfg); key != "" || cfg.Impersonate.UserName != "kubeconfig-as" {
				t.Fatalf("ForCaller = %q, Impersonate %+v; want nothing done", key, cfg.Impersonate)
			}
			if key := tc.credential.CallerKey(tc.ctx); key != "" {
				t.Fatalf("CallerKey = %q", key)
			}
			if _, ok := tc.credential.ImpersonationFor(tc.ctx); ok {
				t.Fatal("ImpersonationFor acts")
			}
			if _, _, _, ok := tc.credential.CallerIdentity(tc.ctx); ok {
				t.Fatal("CallerIdentity acts")
			}
		})
	}
}

// TestCallerCredential_GroupMapping: the prefix goes onto every group,
// reserved system: names never leave Scout whatever the mapping, a user
// without groups has none, and no settings is the default prefix.
func TestCallerCredential_GroupMapping(t *testing.T) {
	cases := []struct {
		name   string
		prefix string
		groups []string
		want   []string
	}{
		{"prefix", "vorpilot:", []string{"admins", "system:masters"}, []string{"vorpilot:admins", "vorpilot:system:masters"}},
		{"empty prefix drops reserved groups", "", []string{"admins", "system:masters", "system:authenticated"}, []string{"admins"}},
		{"spaces before a reserved name do not hide it", "", []string{" system:masters", "\tsystem:nodes", "ops"}, []string{"ops"}},
		{"a name the cluster would see without its spaces is dropped", "vorpilot:", []string{"admins ", "admins\t", "my team"}, []string{"vorpilot:my team"}},
		{"the same without a prefix", "", []string{" admins", "admins ", "ops"}, []string{"ops"}},
		{"a prefix completing system: is dropped too", "sys", []string{"tem:masters", "ops"}, []string{"sysops"}},
		{"no groups", "vp:", nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := NewCallerCredential(active(), &Config{GroupPrefix: tc.prefix}, nil).Groups(tc.groups); !slices.Equal(got, tc.want) {
				t.Fatalf("Groups = %q, want %q", got, tc.want)
			}
		})
	}
	if got := NewCallerCredential(nil, nil, nil).Groups([]string{"dev"}); !slices.Equal(got, []string{DefaultGroupPrefix + "dev"}) {
		t.Fatalf("no settings: Groups = %q, want the default prefix", got)
	}
}

// TestCallerCredential_OneDecisionForAllConsumers: through a real
// ClusterManager, the config the core builds, its informer key, the registry's
// scope identity and kubectl access's impersonation agree for every caller.
func TestCallerCredential_OneDecisionForAllConsumers(t *testing.T) {
	isActive := true
	credential := NewCallerCredential(func() bool { return isActive }, &Config{GroupPrefix: "vp:"}, nil)
	cm, err := kubernetes.NewClusterManagerWithConfig(&rest.Config{Host: "https://127.0.0.1:1", BearerToken: "token"}, "direct")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cm.Stop() })
	cm.SetAppConfig(&config.Config{})
	cm.SetCallerCredential(credential)

	contexts := map[string]context.Context{
		"user with groups":    identity.ContextWithIdentity(context.Background(), "alice@example.com", []string{"dev", "system:masters"}),
		"user without groups": identity.ContextWithIdentity(context.Background(), "bob@example.com", nil),
		"no user":             context.Background(),
	}
	for _, license := range []bool{true, false} {
		isActive = license
		for name, ctx := range contexts {
			cfg, err := cm.GetCallerRestConfig(ctx, "direct")
			if err != nil {
				t.Fatalf("license %v, %s: %v", license, name, err)
			}
			key := cm.CallerKey(ctx)
			idKey, _, idUser, idOK := credential.CallerIdentity(ctx)
			imp, impOK := credential.ImpersonationFor(ctx)
			acts := cfg.Impersonate.UserName != ""
			if acts != (key != "") || acts != idOK || acts != impOK {
				t.Fatalf("license %v, %s: config acts %v, key %q, scope %v, kubectl %v — the decisions diverged",
					license, name, acts, key, idOK, impOK)
			}
			if !acts {
				continue
			}
			if idKey != key || idUser != cfg.Impersonate.UserName || imp.UserName != cfg.Impersonate.UserName ||
				!slices.Equal(imp.Groups, cfg.Impersonate.Groups) {
				t.Fatalf("license %v, %s: config %+v, key %q, scope %q/%q, kubectl %+v", license, name,
					cfg.Impersonate, key, idKey, idUser, imp)
			}
		}
	}
}
