// policy_test.go covers the decision matrix (default, admin, any-group match,
// provider mismatch, every invalid-entry shape, unreadable and unloaded
// documents) and write validation.
package visibility

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"vortilis.com/vorpilot/internal/clusteraccess"
)

func snapshotOf(doc string) *Snapshot {
	return snapshotFromSecret(policySecretObject("7", doc))
}

func docWith(entries string) string {
	return `{"schemaVersion":1,"clusters":{` + entries + `}}`
}

var (
	directProd = Key{ID: "prod", Provider: ProviderDirect}
	agentRC1   = Key{ID: "rc-1", Provider: ProviderAgent, AgentShaped: true}
	directRC1  = Key{ID: "rc-1", Provider: ProviderDirect, AgentShaped: true} // direct context named rc-1
	user       = Identity{Groups: []string{"dev", "ops"}}
	admin      = Identity{Admin: true}
	groupless  = Identity{}
)

func TestDecide_Matrix(t *testing.T) {
	tests := []struct {
		name     string
		snapshot *Snapshot
		identity Identity
		key      Key
		want     Outcome
	}{
		// Loading state.
		{"nil snapshot non-admin", nil, user, directProd, OutcomeNotLoaded},
		{"not loaded non-admin", notLoadedSnapshot, user, directProd, OutcomeNotLoaded},
		{"not loaded admin", notLoadedSnapshot, admin, agentRC1, OutcomeVisible},

		// The built-in default.
		{"default direct", emptySnapshot(), user, directProd, OutcomeVisible},
		{"default direct without groups", emptySnapshot(), groupless, directProd, OutcomeVisible},
		{"default agent", emptySnapshot(), user, agentRC1, OutcomeInvisible},
		{"default agent admin", emptySnapshot(), admin, agentRC1, OutcomeVisible},

		// Explicit modes.
		{"agent all-authenticated", snapshotOf(docWith(`"rc-1":{"provider":"agent","mode":"all-authenticated"}`)), user, agentRC1, OutcomeVisible},
		{"direct admin-only", snapshotOf(docWith(`"prod":{"provider":"direct","mode":"admin-only"}`)), user, directProd, OutcomeInvisible},
		{"direct admin-only admin", snapshotOf(docWith(`"prod":{"provider":"direct","mode":"admin-only"}`)), admin, directProd, OutcomeVisible},
		{"groups one shared", snapshotOf(docWith(`"rc-1":{"provider":"agent","mode":"groups","groups":["qa","ops"]}`)), user, agentRC1, OutcomeVisible},
		{"groups none shared", snapshotOf(docWith(`"rc-1":{"provider":"agent","mode":"groups","groups":["qa"]}`)), user, agentRC1, OutcomeInvisible},
		{"groups identity without groups", snapshotOf(docWith(`"prod":{"provider":"direct","mode":"groups","groups":["qa"]}`)), groupless, directProd, OutcomeInvisible},
		{"groups exact compare", snapshotOf(docWith(`"prod":{"provider":"direct","mode":"groups","groups":["Dev"]}`)), user, directProd, OutcomeInvisible},

		// Valid entry of the other provider in a real rc-* collision → default.
		{"agent entry on direct rc-1 → direct default", snapshotOf(docWith(`"rc-1":{"provider":"agent","mode":"admin-only"}`)), user, directRC1, OutcomeVisible},
		{"direct entry on agent rc-1 → agent default", snapshotOf(docWith(`"rc-1":{"provider":"direct","mode":"all-authenticated"}`)), user, agentRC1, OutcomeInvisible},

		// Invalid entries on a direct key → admin-only regardless of provider.
		{"no provider", snapshotOf(docWith(`"prod":{"mode":"all-authenticated"}`)), user, directProd, OutcomeInvisible},
		{"unknown provider", snapshotOf(docWith(`"prod":{"provider":"kubeconfig","mode":"all-authenticated"}`)), user, directProd, OutcomeInvisible},
		{"provider wrong case", snapshotOf(docWith(`"prod":{"provider":"Direct","mode":"all-authenticated"}`)), user, directProd, OutcomeInvisible},
		{"not decodable string", snapshotOf(docWith(`"prod":"all-authenticated"`)), user, directProd, OutcomeInvisible},
		{"not decodable mode type", snapshotOf(docWith(`"prod":{"provider":"direct","mode":5}`)), user, directProd, OutcomeInvisible},
		{"null entry", snapshotOf(docWith(`"prod":null`)), user, directProd, OutcomeInvisible},
		{"unknown field", snapshotOf(docWith(`"prod":{"provider":"direct","mode":"all-authenticated","users":["x"]}`)), user, directProd, OutcomeInvisible},
		{"field name case", snapshotOf(docWith(`"prod":{"Provider":"direct","mode":"all-authenticated"}`)), user, directProd, OutcomeInvisible},
		{"agent provider on prod", snapshotOf(docWith(`"prod":{"provider":"agent","mode":"all-authenticated"}`)), user, directProd, OutcomeInvisible},
		{"empty mode", snapshotOf(docWith(`"prod":{"provider":"direct","mode":""}`)), user, directProd, OutcomeInvisible},
		{"unknown mode", snapshotOf(docWith(`"prod":{"provider":"direct","mode":"public"}`)), user, directProd, OutcomeInvisible},
		{"groups empty list", snapshotOf(docWith(`"prod":{"provider":"direct","mode":"groups","groups":[]}`)), user, directProd, OutcomeInvisible},
		{"groups missing", snapshotOf(docWith(`"prod":{"provider":"direct","mode":"groups"}`)), user, directProd, OutcomeInvisible},
		{"groups with other mode", snapshotOf(docWith(`"prod":{"provider":"direct","mode":"all-authenticated","groups":["dev"]}`)), user, directProd, OutcomeInvisible},
		{"invalid entry on agent key", snapshotOf(docWith(`"rc-1":{"provider":"agent","mode":"groups","groups":[]}`)), user, agentRC1, OutcomeInvisible},
		{"invalid entry admin", snapshotOf(docWith(`"prod":{"mode":"all-authenticated"}`)), admin, directProd, OutcomeVisible},
		{"invalid neighbor does not leak", snapshotOf(docWith(`"other":{"mode":"x"}`)), user, directProd, OutcomeVisible},

		// Unreadable document → admin-only for everyone.
		{"broken json", snapshotOf(`{"schemaVersion":1,"clusters":{`), user, directProd, OutcomeInvisible},
		{"schemaVersion 2", snapshotOf(`{"schemaVersion":2,"clusters":{}}`), user, directProd, OutcomeInvisible},
		{"schemaVersion 2 admin", snapshotOf(`{"schemaVersion":2,"clusters":{}}`), admin, directProd, OutcomeVisible},

		// Caller input no member can have.
		{"agent provider on non-agent key", emptySnapshot(), user, Key{ID: "prod", Provider: ProviderAgent}, OutcomeInvisible},
		{"unknown key provider", emptySnapshot(), user, Key{ID: "prod", Provider: "other"}, OutcomeInvisible},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Decide(tc.identity, tc.snapshot, tc.key); got != tc.want {
				t.Fatalf("Decide = %v, want %v (effective %+v)", got, tc.want, tc.snapshot.Effective(tc.key))
			}
		})
	}
}

func TestSnapshotEffective_Flags(t *testing.T) {
	snapshot := snapshotOf(docWith(
		`"prod":{"provider":"direct","mode":"groups","groups":["dev"]},` +
			`"bad":{"mode":"admin-only"},` +
			`"rc-1":{"provider":"direct","mode":"all-authenticated"}`))

	if got := snapshot.Effective(directProd); !got.Explicit || got.Invalid || got.Mismatched || got.Policy.Mode != ModeGroups {
		t.Errorf("explicit: %+v", got)
	}
	if got := snapshot.Effective(Key{ID: "bad", Provider: ProviderDirect}); got.Explicit || !got.Invalid || got.Policy.Mode != ModeAdminOnly {
		t.Errorf("invalid: %+v", got)
	}
	if got := snapshot.Effective(agentRC1); got.Explicit || got.Invalid || !got.Mismatched || got.Policy.Mode != ModeAdminOnly {
		t.Errorf("mismatched: %+v", got)
	}
	if got := snapshot.Effective(Key{ID: "none", Provider: ProviderDirect}); got.Explicit || got.Invalid || got.Mismatched || got.Policy.Mode != ModeAllAuthenticated {
		t.Errorf("default: %+v", got)
	}
	if got := snapshotOf("{").Effective(directProd); !got.Invalid || got.Policy.Mode != ModeAdminOnly {
		t.Errorf("unreadable: %+v", got)
	}
	if got := notLoadedSnapshot.Effective(directProd); got.Policy.Mode != ModeAdminOnly {
		t.Errorf("not loaded: %+v", got)
	}
}

// KeyOf maps the core's neutral key: remote → agent, a kubeconfig context →
// direct, the agent shape as the caller found it — so an agent entry on a
// direct rc-* stays Mismatched: the direct default, never the agent's policy.
func TestKeyOf_MapsTheNeutralKey(t *testing.T) {
	for _, tc := range []struct {
		in          clusteraccess.Key
		agentShaped bool
		want        Key
	}{
		{clusteraccess.Key{ID: "prod"}, false, directProd},
		{clusteraccess.Key{ID: "rc-1", Remote: true}, true, agentRC1},
		{clusteraccess.Key{ID: "rc-1"}, true, directRC1},
	} {
		if got := KeyOf(tc.in, tc.agentShaped); got != tc.want {
			t.Errorf("KeyOf(%+v, %v) = %+v, want %+v", tc.in, tc.agentShaped, got, tc.want)
		}
	}
	snapshot := snapshotOf(docWith(`"rc-1":{"provider":"agent","mode":"admin-only"}`))
	key := KeyOf(clusteraccess.Key{ID: "rc-1"}, true)
	if got := snapshot.Effective(key); !got.Mismatched || got.Policy.Mode != ModeAllAuthenticated {
		t.Fatalf("agent entry on a direct rc-1: %+v, want mismatched with the direct default", got)
	}
	if got := Decide(user, snapshot, key); got != OutcomeVisible {
		t.Fatalf("agent entry on a direct rc-1: %v, want visible (direct default)", got)
	}
}

func TestSnapshot_EntriesAndLookup(t *testing.T) {
	snapshot := snapshotOf(docWith(`"b":{"provider":"direct","mode":"admin-only"},"a":{"mode":"x","provider":"agent"}`))
	entries := snapshot.Entries()
	if len(entries) != 2 || entries[0].ClusterID != "a" || entries[1].ClusterID != "b" {
		t.Fatalf("entries not sorted: %+v", entries)
	}
	if entries[0].Err == nil || entries[0].Entry.Provider != ProviderAgent {
		t.Errorf("invalid entry keeps its decoded provider and error: %+v", entries[0])
	}
	if _, ok := snapshot.Lookup("missing"); ok {
		t.Error("lookup of missing id")
	}
	if snapshot.Revision() != "7" || !snapshot.Loaded() || snapshot.Unreadable() != nil {
		t.Errorf("state: rev=%q loaded=%t unreadable=%v", snapshot.Revision(), snapshot.Loaded(), snapshot.Unreadable())
	}
	var none *Snapshot
	if none.Loaded() || none.Revision() != "" || none.Entries() != nil || none.Unreadable() != nil {
		t.Error("nil snapshot must read as not loaded")
	}
}

func TestPolicyValidate(t *testing.T) {
	many := func(n int) []string {
		groups := make([]string, n)
		for i := range groups {
			groups[i] = fmt.Sprintf("g%d", i)
		}
		return groups
	}
	tests := []struct {
		name   string
		policy Policy
		ok     bool
	}{
		{"all-authenticated", Policy{Mode: ModeAllAuthenticated}, true},
		{"admin-only", Policy{Mode: ModeAdminOnly}, true},
		{"groups one", Policy{Mode: ModeGroups, Groups: []string{"dev"}}, true},
		{"groups 64", Policy{Mode: ModeGroups, Groups: many(MaxGroups)}, true},
		{"groups 65", Policy{Mode: ModeGroups, Groups: many(MaxGroups + 1)}, false},
		{"group 253 chars", Policy{Mode: ModeGroups, Groups: []string{strings.Repeat("é", MaxGroupLength)}}, true},
		{"group 254 chars", Policy{Mode: ModeGroups, Groups: []string{strings.Repeat("a", MaxGroupLength+1)}}, false},
		{"group empty string", Policy{Mode: ModeGroups, Groups: []string{""}}, false},
		{"group invalid utf8", Policy{Mode: ModeGroups, Groups: []string{"\xff"}}, false},
		{"groups duplicate", Policy{Mode: ModeGroups, Groups: []string{"dev", "dev"}}, false},
		{"groups empty", Policy{Mode: ModeGroups}, false},
		{"groups on all-authenticated", Policy{Mode: ModeAllAuthenticated, Groups: []string{"dev"}}, false},
		{"empty mode", Policy{}, false},
		{"unknown mode", Policy{Mode: "public"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.policy.Validate()
			if (err == nil) != tc.ok {
				t.Fatalf("Validate = %v, want ok=%t", err, tc.ok)
			}
			if err != nil && !errors.Is(err, ErrInvalidPolicy) {
				t.Fatalf("error %v does not wrap ErrInvalidPolicy", err)
			}
		})
	}
}

func TestEntryValidate_Provider(t *testing.T) {
	policy := Policy{Mode: ModeAdminOnly}
	if err := (Entry{Provider: ProviderDirect, Policy: policy}).Validate(false); err != nil {
		t.Errorf("direct: %v", err)
	}
	if err := (Entry{Provider: ProviderAgent, Policy: policy}).Validate(true); err != nil {
		t.Errorf("agent on rc-*: %v", err)
	}
	if err := (Entry{Provider: ProviderAgent, Policy: policy}).Validate(false); !errors.Is(err, ErrInvalidPolicy) {
		t.Errorf("agent on non-agent key: %v", err)
	}
	if err := (Entry{Policy: policy}).Validate(true); !errors.Is(err, ErrInvalidPolicy) {
		t.Errorf("no provider: %v", err)
	}
}

func TestOutcome_Err(t *testing.T) {
	if OutcomeVisible.Err() != nil || !OutcomeVisible.Visible() {
		t.Error("visible")
	}
	if !errors.Is(OutcomeNotLoaded.Err(), ErrVisibilityNotLoaded) || OutcomeNotLoaded.Visible() {
		t.Error("not loaded")
	}
	var zero Outcome
	if !errors.Is(zero.Err(), ErrNotVisible) || zero.Visible() {
		t.Error("zero outcome must fail closed")
	}
}

func TestDefaultPolicy(t *testing.T) {
	if DefaultPolicy(ProviderDirect).Mode != ModeAllAuthenticated {
		t.Error("direct default")
	}
	if DefaultPolicy(ProviderAgent).Mode != ModeAdminOnly || DefaultPolicy("x").Mode != ModeAdminOnly {
		t.Error("agent / unknown default")
	}
}
