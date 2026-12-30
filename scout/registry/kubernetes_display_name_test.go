// kubernetes_display_name_test.go pins the two names of an agent cluster: the
// agent's own name is updated only when it changes, the hub's override is
// published in its place and projected on the wire, and clearing it brings the
// agent's name back.
package registry

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestKubernetesStore_DisplayNames(t *testing.T) {
	ctx := context.Background()
	store, dynamicClient, _ := newFakeKubernetesStore(t)
	registration, _, err := store.Resolve(ctx, ResolveRequest{
		InstallationID: "installation-identity-0001", ClusterFingerprint: "fingerprint-a", DisplayName: "spoke",
	})
	if err != nil {
		t.Fatal(err)
	}
	if registration.DisplayName != "spoke" || registration.AgentDisplayName != "spoke" || registration.DisplayNameOverridden {
		t.Fatalf("enrolled registration names = %q %q %v", registration.DisplayName, registration.AgentDisplayName, registration.DisplayNameOverridden)
	}
	updates := func() int {
		count := 0
		for _, action := range dynamicClient.Actions() {
			if action.GetVerb() == "update" {
				count++
			}
		}
		return count
	}
	before := updates()

	// The agent's name: no write for no name or the same name.
	for _, name := range []string{"", "spoke"} {
		if changed, err := store.SetAgentDisplayName(ctx, registration.ClusterID, name, 0); err != nil || changed {
			t.Fatalf("SetAgentDisplayName(%q) = %v, %v; want no change", name, changed, err)
		}
	}
	if got := updates() - before; got != 0 {
		t.Fatalf("%d writes without a change", got)
	}
	if changed, err := store.SetAgentDisplayName(ctx, registration.ClusterID, "spoke-renamed", 0); err != nil || !changed {
		t.Fatalf("agent rename = %v, %v", changed, err)
	}
	if got, _ := store.Get(ctx, registration.ClusterID); got.DisplayName != "spoke-renamed" || got.AgentDisplayName != "spoke-renamed" {
		t.Fatalf("after the agent's rename = %q %q", got.DisplayName, got.AgentDisplayName)
	}

	// The hub's override takes the agent's name's place, also after the agent
	// reports yet another name.
	overridden, err := store.SetDisplayNameOverride(ctx, registration.ClusterID, "prod-east")
	if err != nil || overridden.DisplayName != "prod-east" || overridden.AgentDisplayName != "spoke-renamed" || !overridden.DisplayNameOverridden {
		t.Fatalf("override = %+v, %v", overridden, err)
	}
	wire := registrationToProto(overridden)
	if wire.GetDisplayName() != "prod-east" || wire.GetAgentDisplayName() != "spoke-renamed" || !wire.GetDisplayNameOverridden() {
		t.Fatalf("wire names = %q %q %v", wire.GetDisplayName(), wire.GetAgentDisplayName(), wire.GetDisplayNameOverridden())
	}
	if _, err := store.SetAgentDisplayName(ctx, registration.ClusterID, "spoke-third", 0); err != nil {
		t.Fatal(err)
	}
	if got, _ := store.Get(ctx, registration.ClusterID); got.DisplayName != "prod-east" || got.AgentDisplayName != "spoke-third" {
		t.Fatalf("override after the agent's rename = %q %q", got.DisplayName, got.AgentDisplayName)
	}
	before = updates()
	if _, err := store.SetDisplayNameOverride(ctx, registration.ClusterID, "prod-east"); err != nil || updates() != before {
		t.Fatalf("the same override wrote again (err %v)", err)
	}

	// Clearing it brings the agent's name back.
	cleared, err := store.SetDisplayNameOverride(ctx, registration.ClusterID, "")
	if err != nil || cleared.DisplayName != "spoke-third" || cleared.DisplayNameOverridden {
		t.Fatalf("clear = %+v, %v", cleared, err)
	}
}

func TestKubernetesStore_DisplayNamesRefuseInvalidAndMissing(t *testing.T) {
	ctx := context.Background()
	store, _, _ := newFakeKubernetesStore(t)
	registration, _, err := store.Resolve(ctx, ResolveRequest{
		InstallationID: "installation-identity-0001", ClusterFingerprint: "fingerprint-a", DisplayName: "spoke",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		" spoke", "spoke\n", strings.Repeat("n", 254), "\xff", "a\tb", "a\u0085b", "a\u2028b", "a\u2029b", "spo\u200bke", "\u202espoke",
	} {
		if _, err := store.SetAgentDisplayName(ctx, registration.ClusterID, name, 1); !errors.Is(err, ErrInvalidRegistrationInput) {
			t.Fatalf("agent name %q: err = %v", name, err)
		}
		if _, err := store.SetDisplayNameOverride(ctx, registration.ClusterID, name); !errors.Is(err, ErrInvalidRegistrationInput) {
			t.Fatalf("override %q: err = %v", name, err)
		}
		if _, _, err := store.Resolve(ctx, ResolveRequest{
			InstallationID: "installation-identity-0002", ClusterFingerprint: "fingerprint-b", DisplayName: name,
		}); !errors.Is(err, ErrInvalidRegistrationInput) {
			t.Fatalf("enrollment as %q: err = %v", name, err)
		}
	}
	if _, err := store.SetDisplayNameOverride(ctx, "rc-missing", "x"); err == nil {
		t.Fatal("a missing registration was renamed")
	}
	if _, err := store.SetAgentDisplayName(ctx, "rc-missing", "x", 1); err == nil {
		t.Fatal("a missing registration took the agent's name")
	}
}

// During a rollout old and new agent processes report side by side: the most
// recently started one wins whatever order their reports arrive in.
func TestKubernetesStore_AgentDisplayNameOrderedByProcessStart(t *testing.T) {
	ctx := context.Background()
	store, _, _ := newFakeKubernetesStore(t)
	registration, _, err := store.Resolve(ctx, ResolveRequest{
		InstallationID: "installation-identity-0001", ClusterFingerprint: "fingerprint-a", DisplayName: "old",
	})
	if err != nil {
		t.Fatal(err)
	}
	name := func() (string, int64) {
		got, err := store.Get(ctx, registration.ClusterID)
		if err != nil {
			t.Fatal(err)
		}
		return got.AgentDisplayName, got.AgentDisplayNameStartedAt
	}
	steps := []struct {
		report  string
		started int64
		changed bool
		want    string
		wantAt  int64
	}{
		{"old", 100, false, "old", 100},   // the enrolled name, now ordered
		{"new", 200, true, "new", 200},    // a new process of the rollout
		{"old", 150, false, "new", 200},   // an old process reconnecting
		{"old", 0, false, "new", 200},     // unordered never beats ordered
		{"new", 300, false, "new", 300},   // a restart with the same name moves the time only
		{"newer", 250, false, "new", 300}, // older than the recorded process, whatever the name
		{"newest", 400, true, "newest", 400},
	}
	for _, step := range steps {
		changed, err := store.SetAgentDisplayName(ctx, registration.ClusterID, step.report, step.started)
		got, at := name()
		if err != nil || changed != step.changed || got != step.want || at != step.wantAt {
			t.Fatalf("report %q@%d: changed=%v err=%v, recorded %q@%d; want changed=%v %q@%d",
				step.report, step.started, changed, err, got, at, step.changed, step.want, step.wantAt)
		}
	}
}

// An agent whose clock was once far ahead must not keep its name for good, nor
// one recorded before the bound existed.
func TestKubernetesStore_AgentDisplayNameIgnoresAStartInTheFuture(t *testing.T) {
	ctx := context.Background()
	store, _, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	registration, _, err := store.Resolve(ctx, ResolveRequest{
		InstallationID: "installation-identity-0001", ClusterFingerprint: "fingerprint-a", DisplayName: "enrolled",
	})
	if err != nil {
		t.Fatal(err)
	}
	report := func(name string, started time.Time) {
		t.Helper()
		if changed, err := store.SetAgentDisplayName(ctx, registration.ClusterID, name, started.UnixNano()); err != nil || !changed {
			t.Fatalf("report %q started %s: changed=%v err=%v", name, started, changed, err)
		}
	}
	report("clock-ahead", now.AddDate(100, 0, 0))
	now = now.Add(maxStartedAhead + time.Minute)
	report("clock-right", now)

	// Recorded with a start in the future, as an earlier version did.
	now = now.AddDate(50, 0, 0)
	report("recorded-ahead", now)
	now = now.AddDate(-49, 0, 0)
	report("clock-right-again", now)
}
