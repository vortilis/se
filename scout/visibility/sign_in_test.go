// sign_in_test.go verifies the sign-in section: absent is
// "any for everyone", the default and the per-user entries decide, the section
// is read strictly and an invalid or unreadable one fails closed, not loaded
// is an error, SetSignIn writes with compare-and-swap, keeps the visibility
// entries byte for byte, removes the section for the default and refuses an
// invalid policy.
package visibility

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func signInDoc(section string) string {
	return `{"schemaVersion":1,"clusters":{},"signIn":` + section + `}`
}

func TestSignIn_AbsentIsAnyForEveryone(t *testing.T) {
	policy, err := snapshotFromSecret(policySecretObject("1", docWith(""))).SignIn()
	if err != nil || policy.RequiresObject("alice@example.com") || policy.ModeFor("x") != SignInAny {
		t.Fatalf("absent section = %+v, %v", policy, err)
	}
	if policy, err := emptySnapshot().SignIn(); err != nil || policy.RequiresObject("alice@example.com") {
		t.Fatalf("missing Secret = %+v, %v", policy, err)
	}
}

func TestSignIn_DefaultAndEntriesDecide(t *testing.T) {
	policy, err := snapshotFromSecret(policySecretObject("1", signInDoc(`{"default":"object-required","users":{"breakglass@example.com":"any"}}`))).SignIn()
	if err != nil {
		t.Fatal(err)
	}
	if !policy.RequiresObject("alice@example.com") || policy.RequiresObject(" BreakGlass@Example.com ") {
		t.Fatalf("modes: %+v", policy)
	}
	reverse, _ := snapshotFromSecret(policySecretObject("1", signInDoc(`{"users":{"contractor@example.com":"object-required"}}`))).SignIn()
	if reverse.RequiresObject("alice@example.com") || !reverse.RequiresObject("contractor@example.com") {
		t.Fatalf("entry only: %+v", reverse)
	}
}

func TestSignIn_StrictAndFailClosed(t *testing.T) {
	for name, doc := range map[string]string{
		"unknown field":  signInDoc(`{"default":"any","later":true}`),
		"unknown mode":   signInDoc(`{"default":"sometimes"}`),
		"unnormalized":   signInDoc(`{"users":{"Alice@Example.com":"any"}}`),
		"not an object":  signInDoc(`"any"`),
		"unreadable doc": `{"schemaVersion":9}`,
	} {
		if _, err := snapshotFromSecret(policySecretObject("1", doc)).SignIn(); !errors.Is(err, ErrInvalidSignInPolicy) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := (*Snapshot)(nil).SignIn(); !errors.Is(err, ErrInvalidSignInPolicy) {
		t.Fatalf("not loaded: %v", err)
	}
}

func TestSetSignIn_CASKeepsEntriesAndRemovesTheDefault(t *testing.T) {
	entry := `{ "provider" : "direct", "mode" : "admin-only" }`
	api := newFakeAPI(t, policySecretObject("100", docWith(`"prod":`+entry)))
	store := newTestStore(t, api)
	ctx := context.Background()

	required := SignInPolicy{Default: SignInObjectRequired, Users: map[string]SignInMode{"breakglass@example.com": SignInAny}}
	if _, err := store.SetSignIn(ctx, required, "99"); !errors.Is(err, ErrRevisionMismatch) {
		t.Fatalf("stale revision: %v", err)
	}
	revision, err := store.SetSignIn(ctx, required, "100")
	if err != nil {
		t.Fatal(err)
	}
	if raw := storedRaw(t, api); raw["prod"] != entry {
		t.Fatalf("visibility entry changed: %s", raw["prod"])
	}
	if stored, err := store.Snapshot().SignIn(); err != nil || !stored.RequiresObject("alice@example.com") {
		t.Fatalf("stored = %+v, %v", stored, err)
	}
	updates := api.updates.Load()
	if again, err := store.SetSignIn(ctx, required, revision); err != nil || again != revision || api.updates.Load() != updates {
		t.Fatalf("an identical policy rewrote: %q %v", again, err)
	}
	if _, err := store.SetSignIn(ctx, SignInPolicy{Default: "sometimes"}, revision); !errors.Is(err, ErrInvalidSignInPolicy) {
		t.Fatalf("invalid policy: %v", err)
	}

	if _, err := store.SetSignIn(ctx, SignInPolicy{Default: SignInAny}, revision); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(api.stored(t).Data[DataKey]), fieldSignIn) {
		t.Fatalf("the default was written: %s", api.stored(t).Data[DataKey])
	}
}
