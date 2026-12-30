// kubectl_test.go covers the kubectl section of the policy document:
// the default section, strict decoding that fails closed, the
// decision (visibility AND rule, "off" refusing admins too, overrides only for
// their own provider), SetKubectl's CAS that keeps visibility entries byte for
// byte, DeleteIf removing a kubectl override with or without a visibility
// entry, and a visibility write keeping the section — what a replica of an
// older build does during a rolling upgrade.
package visibility

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

const kubectlSection = `{"defaults":{"agent":{"mode":"off"},"direct":{"mode":"groups","groups":["ops"]}},` +
	`"clusters":{"prod":{"provider":"direct","mode":"all-authenticated"},"rc-1":{"provider":"agent","mode":"admin-only"}},` +
	`"leaseHours":12,"idleDays":7,"maxLifetimeDays":90,"leaseResetBefore":"2026-11-08T12:00:00Z"}`

func kubectlDoc(section string) string {
	return `{"schemaVersion":1,"clusters":{},"kubectl":` + section + `}`
}

func TestKubectl_DefaultSectionWhenAbsent(t *testing.T) {
	settings, err := snapshotFromSecret(policySecretObject("1", docWith(""))).Kubectl()
	if err != nil {
		t.Fatal(err)
	}
	if settings.LeaseHours != 24 || settings.IdleDays != 30 || settings.MaxLifetimeDays != 0 {
		t.Fatalf("defaults = %+v", settings)
	}
	for _, provider := range []Provider{ProviderDirect, ProviderAgent} {
		if rule := settings.Defaults[provider]; rule.Off || rule.Policy.Mode != ModeAdminOnly {
			t.Errorf("%s default = %+v, want admin-only", provider, rule)
		}
	}
	if settings, err := emptySnapshot().Kubectl(); err != nil || settings.LeaseHours != 24 {
		t.Fatalf("missing Secret: %+v, %v", settings, err)
	}
}

func TestKubectl_DecodesTheSection(t *testing.T) {
	settings, err := snapshotFromSecret(policySecretObject("1", kubectlDoc(kubectlSection))).Kubectl()
	if err != nil {
		t.Fatal(err)
	}
	if !settings.Defaults[ProviderAgent].Off || settings.Defaults[ProviderDirect].Policy.Groups[0] != "ops" {
		t.Fatalf("defaults = %+v", settings.Defaults)
	}
	if settings.Lease() != 12*time.Hour || settings.Idle() != 7*24*time.Hour || settings.MaxLifetime() != 90*24*time.Hour {
		t.Fatalf("durations = %v %v %v", settings.Lease(), settings.Idle(), settings.MaxLifetime())
	}
	if !settings.LeaseResetBefore.Equal(time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("leaseResetBefore = %v", settings.LeaseResetBefore)
	}
	encoded, err := encodeKubectl(settings)
	if err != nil {
		t.Fatal(err)
	}
	again, err := decodeKubectl(encoded)
	if err != nil || again.LeaseHours != 12 || again.Clusters["rc-1"].Provider != ProviderAgent {
		t.Fatalf("round trip = %+v, %v", again, err)
	}
}

func TestKubectl_ContextPrefix(t *testing.T) {
	// A section written before the field, and the default section, use "vp-".
	for name, doc := range map[string]string{"absent key": kubectlDoc(kubectlSection), "no section": docWith("")} {
		settings, err := snapshotFromSecret(policySecretObject("1", doc)).Kubectl()
		if err != nil || settings.ContextPrefix != DefaultKubectlContextPrefix {
			t.Fatalf("%s: prefix = %q, %v", name, settings.ContextPrefix, err)
		}
	}
	// An empty prefix is kept as "none", not turned back into the default.
	for _, prefix := range []string{"", "hub.a_1-"} {
		section := strings.Replace(kubectlSection, `"leaseHours":12`, `"leaseHours":12,"contextPrefix":"`+prefix+`"`, 1)
		settings, err := decodeKubectl([]byte(section))
		if err != nil || settings.ContextPrefix != prefix {
			t.Fatalf("decode %q = %q, %v", prefix, settings.ContextPrefix, err)
		}
		encoded, err := encodeKubectl(settings)
		if err != nil || !strings.Contains(string(encoded), `"contextPrefix":"`+prefix+`"`) {
			t.Fatalf("encode %q = %s, %v", prefix, encoded, err)
		}
		if again, err := decodeKubectl(encoded); err != nil || again.ContextPrefix != prefix {
			t.Fatalf("round trip %q = %q, %v", prefix, again.ContextPrefix, err)
		}
	}
}

// The lease renewal is sign-in for everyone by default and
// written only when it says more, so an older replica (which refuses unknown
// fields) reads such a document as before; users are stored normalized.
func TestKubectl_LeaseRenewal(t *testing.T) {
	settings, err := decodeKubectl([]byte(kubectlSection))
	if err != nil || settings.RenewsOnKubectlUse("anyone@example.com") {
		t.Fatalf("absent key renews: %v", err)
	}
	encoded, err := encodeKubectl(settings)
	if err != nil || strings.Contains(string(encoded), "leaseRenewal") {
		t.Fatalf("sign-in for everyone is written: %s, %v", encoded, err)
	}
	settings.LeaseRenewal = LeaseRenewal{Default: RenewalSignIn, Users: map[string]RenewalMode{"alice@example.com": RenewalKubectlUse}}
	encoded, err = encodeKubectl(settings)
	if err != nil || !strings.Contains(string(encoded), `"leaseRenewal":{"default":"sign-in","users":{"alice@example.com":"kubectl-use"}}`) {
		t.Fatalf("an entry is not written: %s, %v", encoded, err)
	}
	again, err := decodeKubectl(encoded)
	if err != nil || !again.RenewsOnKubectlUse("ALICE@example.com") || again.RenewsOnKubectlUse("bob@example.com") {
		t.Fatalf("round trip = %+v, %v", again.LeaseRenewal, err)
	}
	if DefaultKubectlSettings().RenewsOnKubectlUse("anyone@example.com") {
		t.Fatal("the default section trusts kubectl use")
	}
	for name, renewal := range map[string]string{
		"unknown default": `{"default":"always"}`,
		"unknown mode":    `{"users":{"a@example.com":"sometimes"}}`,
		"not normalized":  `{"users":{"Alice@Example.com":"kubectl-use"}}`,
		"empty user":      `{"users":{"":"kubectl-use"}}`,
		"unknown field":   `{"groups":["sre"]}`,
	} {
		section := strings.Replace(kubectlSection, `"leaseHours":12`, `"leaseHours":12,"leaseRenewal":`+renewal, 1)
		if _, err := decodeKubectl([]byte(section)); !errors.Is(err, ErrInvalidKubectlPolicy) {
			t.Errorf("%s: %v, want ErrInvalidKubectlPolicy", name, err)
		}
	}
}

func TestKubectl_InvalidSectionFailsClosed(t *testing.T) {
	cases := map[string]string{
		"unknown field":         strings.Replace(kubectlSection, `"leaseHours":12`, `"leaseHours":12,"users":["u"]`, 1),
		"unknown mode":          strings.Replace(kubectlSection, `{"mode":"off"}`, `{"mode":"sometimes"}`, 1),
		"missing default":       `{"defaults":{"direct":{"mode":"admin-only"}},"clusters":{},"leaseHours":24,"idleDays":30,"maxLifetimeDays":0}`,
		"lease out of range":    strings.Replace(kubectlSection, `"leaseHours":12`, `"leaseHours":0`, 1),
		"off with groups":       strings.Replace(kubectlSection, `{"mode":"off"}`, `{"mode":"off","groups":["x"]}`, 1),
		"default with provider": strings.Replace(kubectlSection, `"agent":{"mode":"off"}`, `"agent":{"provider":"agent","mode":"off"}`, 1),
		"null":                  `null`,
		"prefix with a space":   strings.Replace(kubectlSection, `"leaseHours":12`, `"leaseHours":12,"contextPrefix":"my hub-"`, 1),
		"prefix too long":       strings.Replace(kubectlSection, `"leaseHours":12`, `"leaseHours":12,"contextPrefix":"seventeen-chars-x"`, 1),
		"prefix in capitals":    strings.Replace(kubectlSection, `"leaseHours":12`, `"leaseHours":12,"contextPrefix":"VP-"`, 1),
		"prefix with a dash":    strings.Replace(kubectlSection, `"leaseHours":12`, `"leaseHours":12,"contextPrefix":"-vp-"`, 1),
		"prefix with a dot":     strings.Replace(kubectlSection, `"leaseHours":12`, `"leaseHours":12,"contextPrefix":".vp"`, 1),
	}
	admin := Identity{Admin: true}
	key := Key{ID: "prod", Provider: ProviderDirect}
	for name, section := range cases {
		t.Run(name, func(t *testing.T) {
			snapshot := snapshotFromSecret(policySecretObject("1", kubectlDoc(section)))
			if _, err := snapshot.Kubectl(); !errors.Is(err, ErrInvalidKubectlPolicy) {
				t.Fatalf("Kubectl() error = %v", err)
			}
			if KubectlDecide(admin, snapshot, key).Visible() {
				t.Fatal("invalid section let an admin through")
			}
		})
	}
	unreadable := snapshotFromSecret(policySecretObject("1", `{"schemaVersion":2}`))
	if _, err := unreadable.Kubectl(); err == nil {
		t.Fatal("unreadable document gave a kubectl section")
	}
	if _, err := (*Snapshot)(nil).Kubectl(); !errors.Is(err, ErrInvalidKubectlPolicy) {
		t.Fatalf("not loaded: %v", err)
	}
}

func TestKubectlDecide(t *testing.T) {
	snapshot := snapshotFromSecret(policySecretObject("1",
		`{"schemaVersion":1,"clusters":{"hidden":{"provider":"direct","mode":"admin-only"}},"kubectl":`+kubectlSection+`}`))
	admin := Identity{Admin: true}
	ops := Identity{Groups: []string{"ops"}}
	dev := Identity{Groups: []string{"dev"}}
	cases := []struct {
		name     string
		identity Identity
		key      Key
		want     bool
	}{
		{"direct default groups: member", ops, Key{ID: "stage", Provider: ProviderDirect}, true},
		{"direct default groups: non-member", dev, Key{ID: "stage", Provider: ProviderDirect}, false},
		{"direct default groups: admin passes", admin, Key{ID: "stage", Provider: ProviderDirect}, true},
		{"override all-authenticated", dev, Key{ID: "prod", Provider: ProviderDirect}, true},
		{"agent default off: admin refused", admin, Key{ID: "rc-9", Provider: ProviderAgent, AgentShaped: true}, false},
		{"agent override admin-only: admin", admin, Key{ID: "rc-1", Provider: ProviderAgent, AgentShaped: true}, true},
		{"agent override admin-only: member", ops, Key{ID: "rc-1", Provider: ProviderAgent, AgentShaped: true}, false},
		// A direct context colliding with the agent id: the agent override is ignored.
		{"override of the other provider ignored", dev, Key{ID: "rc-1", Provider: ProviderDirect, AgentShaped: true}, false},
		// kubectl never reaches a cluster the UI does not show.
		{"invisible cluster", ops, Key{ID: "hidden", Provider: ProviderDirect}, false},
	}
	for _, tc := range cases {
		if got := KubectlDecide(tc.identity, snapshot, tc.key).Visible(); got != tc.want {
			t.Errorf("%s: visible=%v, want %v", tc.name, got, tc.want)
		}
	}
	if got := KubectlDecide(admin, nil, Key{ID: "stage", Provider: ProviderDirect}); got.Visible() {
		t.Error("policy not loaded let an admin through kubectl")
	}
}

func TestSetKubectl_CASAndVisibilityEntriesByteForByte(t *testing.T) {
	entry := `{ "provider" : "direct", "mode" : "admin-only" }`
	api := newFakeAPI(t, policySecretObject("100", docWith(`"prod":`+entry)))
	store := newTestStore(t, api)
	ctx := context.Background()

	settings := DefaultKubectlSettings()
	settings.LeaseHours = 48
	settings.Clusters["prod"] = KubectlClusterRule{Provider: ProviderDirect, Rule: KubectlRule{Off: true}}
	if _, err := store.SetKubectl(ctx, settings, "99"); !errors.Is(err, ErrRevisionMismatch) {
		t.Fatalf("stale revision: %v", err)
	}
	revision, err := store.SetKubectl(ctx, settings, "100")
	if err != nil {
		t.Fatal(err)
	}
	if raw := storedRaw(t, api); raw["prod"] != entry {
		t.Fatalf("visibility entry changed: %s", raw["prod"])
	}
	stored, err := store.Snapshot().Kubectl()
	if err != nil || stored.LeaseHours != 48 || !stored.Clusters["prod"].Rule.Off {
		t.Fatalf("stored section = %+v, %v", stored, err)
	}
	updates := api.updates.Load()
	if again, err := store.SetKubectl(ctx, settings, revision); err != nil || again != revision || api.updates.Load() != updates {
		t.Fatalf("identical settings rewrote: %q %v", again, err)
	}
	invalid := DefaultKubectlSettings()
	invalid.LeaseHours = 0
	if _, err := store.SetKubectl(ctx, invalid, revision); !errors.Is(err, ErrInvalidKubectlPolicy) {
		t.Fatalf("invalid settings: %v", err)
	}
}

func TestSetKubectl_RepairsAnInvalidSection(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", kubectlDoc(`{"bogus":true}`)))
	store := newTestStore(t, api)
	if _, err := store.SetKubectl(context.Background(), DefaultKubectlSettings(), "100"); err != nil {
		t.Fatalf("repair: %v", err)
	}
	if _, err := store.Snapshot().Kubectl(); err != nil {
		t.Fatalf("repaired section still invalid: %v", err)
	}
}

func TestDeleteIf_RemovesKubectlOverrideIndependently(t *testing.T) {
	// rc-1 has a kubectl override but no visibility entry: it must still go.
	api := newFakeAPI(t, policySecretObject("100", kubectlDoc(kubectlSection)))
	store := newTestStore(t, api)
	removed, err := store.DeleteIf(context.Background(), "rc-1", ProviderAgent)
	if err != nil || !removed {
		t.Fatalf("DeleteIf = %v, %v", removed, err)
	}
	settings, err := store.Snapshot().Kubectl()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := settings.Clusters["rc-1"]; ok {
		t.Fatal("kubectl override survived the removal")
	}
	if _, ok := settings.Clusters["prod"]; !ok || settings.LeaseHours != 12 {
		t.Fatalf("the rest of the section changed: %+v", settings)
	}
	// An override of the other provider stays.
	if removed, err := store.DeleteIf(context.Background(), "prod", ProviderAgent); err != nil || removed {
		t.Fatalf("other provider removed: %v, %v", removed, err)
	}
}

func TestVisibilitySet_KeepsTheKubectlSectionByteForByte(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", kubectlDoc(kubectlSection)))
	store := newTestStore(t, api)
	if _, err := store.Set(context.Background(), "prod", Assign(directGroupsDev, false), "100"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(api.stored(t).Data[DataKey]), `"kubectl":`+kubectlSection) {
		t.Fatalf("kubectl section changed by a visibility write: %s", api.stored(t).Data[DataKey])
	}
}
