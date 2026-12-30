// access_test.go covers whom an administrator keeps out as the registry sees it:
// the refusal of blocked users and of users whose seat was
// freed, by a snapshot of the policy document — under any spelling of the name,
// administrators included or not, before the policy was read and without one —
// and the ledger forgetting them.
package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pbv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
)

// fakeAccess is the policy document with nothing but its access section, as a
// Store would publish it.
type fakeAccess struct {
	blocked  map[string]any
	released map[string]any
	current  atomic.Pointer[visibility.Snapshot]
}

func newFakeAccess() *fakeAccess {
	access := &fakeAccess{blocked: map[string]any{}, released: map[string]any{}}
	access.publish()
	return access
}

func (a *fakeAccess) Snapshot() *visibility.Snapshot { return a.current.Load() }

func (a *fakeAccess) publish() {
	document, err := json.Marshal(map[string]any{
		"schemaVersion": 1, "access": map[string]any{"blocked": a.blocked, "released": a.released},
	})
	if err != nil {
		panic(err)
	}
	a.current.Store(visibility.ParseSnapshot("1", document))
}

func (a *fakeAccess) block(user string) {
	a.blocked[user] = map[string]string{"at": "2026-12-27T00:52:03Z", "by": "root@example.com"}
	a.publish()
}

func (a *fakeAccess) unblock(user string) {
	delete(a.blocked, user)
	a.publish()
}

func (a *fakeAccess) release(user string, until time.Time) {
	a.released[user] = map[string]string{"until": until.UTC().Format(time.RFC3339Nano), "by": "other-root@example.com"}
	a.publish()
}

func asUser(user string, groups ...string) context.Context {
	return identity.ContextWithIdentity(context.Background(), user, groups)
}

func TestAccessRefusal_KeepsOutTheBlockedAndTheFreed(t *testing.T) {
	h := newSeatHarness(t, 5)
	h.access.release("Bob@example.com ", time.Now().Add(ReleaseHold))
	h.access.release("root@example.com", time.Now().Add(ReleaseHold))
	h.access.block("eve@example.com")

	err := h.AccessRefusal(asUser("Bob@example.com"))
	if status.Code(err) != codes.ResourceExhausted || !strings.Contains(err.Error(), "an administrator freed yours; try again in 5 min") {
		t.Errorf("bob, freed: %v", err)
	}
	// The web UI knows a block by this text, whole (grpcWeb-guards.ts).
	if err := h.AccessRefusal(asUser(" EVE@example.com", "admins")); status.Code(err) != codes.PermissionDenied || status.Convert(err).Message() != "blocked by admin" {
		t.Errorf("eve, an administrator, blocked: %v", err)
	}
	var none *SessionRegistry
	for who, err := range map[string]error{
		"alice":                    h.AccessRefusal(asUser("alice@example.com")),
		"an administrator, freed":  h.AccessRefusal(asUser("root@example.com", "admins")),
		"a call without a user":    h.AccessRefusal(context.Background()),
		"a hub without a registry": none.AccessRefusal(asUser("bob@example.com")),
	} {
		if err != nil {
			t.Errorf("%s: %v", who, err)
		}
	}

	h.access.release("Bob@example.com ", time.Now().Add(-time.Second))
	h.access.unblock("eve@example.com")
	for _, user := range []string{"bob@example.com", "eve@example.com"} {
		if err := h.AccessRefusal(asUser(user)); err != nil {
			t.Errorf("%s after it ended: %v", user, err)
		}
	}
}

func TestAccessRefusal_NotReadyBeforeThePolicyIsReadAndNobodyWithoutOne(t *testing.T) {
	h := newSeatHarness(t, 5)
	h.access.current.Store(&visibility.Snapshot{})
	for _, groups := range [][]string{nil, {"admins"}} {
		if err := h.AccessRefusal(asUser("alice@example.com", groups...)); status.Code(err) != codes.Unavailable {
			t.Errorf("groups %v before the first read: %v, want Unavailable", groups, err)
		}
	}
	h.SessionRegistry.access = nil
	if err := h.AccessRefusal(asUser("alice@example.com")); err != nil || h.IsBlocked("alice@example.com") {
		t.Errorf("without a policy: %v", err)
	}
	h.DropKeptOut() // nothing to drop, no panic
}

func TestDropKeptOut_TheLedgerForgetsThem(t *testing.T) {
	h := newSeatHarness(t, 0)
	h.signIn(t, "alice@example.com", "bob@example.com", "Eve@example.com")
	for _, user := range []string{"alice@example.com", "bob@example.com", "eve@example.com"} {
		if _, err := h.rule.AdmitKubectl(user); err != nil {
			t.Fatal(err)
		}
	}
	h.access.block("eve@example.com")
	h.access.release("bob@example.com", time.Now().Add(time.Minute))
	h.DropKeptOut()
	if h.users() != "alice@example.com" || h.Len() != 1 {
		t.Fatalf("seats = %s (%d sessions), want alice alone", h.users(), h.Len())
	}
	if len(h.kubectlAdmitted) != 1 {
		t.Errorf("admissions left: %v", h.kubectlAdmitted)
	}
	var none *SessionRegistry
	none.DropKeptOut()
}

func TestSeats_ABlockedUserGetsNothingNew(t *testing.T) {
	h := newSeatHarness(t, 5)
	h.signIn(t, "alice@example.com")
	h.kubectl["alice@example.com"] = time.Now()
	h.access.block("alice@example.com")
	// The session that was running is not renewed either: this is the block
	// that lands between GetSession's own check and the ledger.
	if known, _, err := h.TouchOrRegisterWithSeatLimit("Alice@example.com", h.ttl, h.limit); known || !errors.Is(err, ErrUserBlocked) {
		t.Errorf("the UI: known = %v, err = %v", known, err)
	}
	if h.ReservePortForwardSeat("lease-1", "alice@example.com", h.ttl, h.limit) {
		t.Error("a port-forward was allowed")
	}
	if err := h.rule.MayRenew("Alice@example.com"); !errors.Is(err, ErrUserBlocked) {
		t.Errorf("a kubectl lease: %v", err)
	}
	h.DropKeptOut()
	if h.users() != "" {
		t.Errorf("seats = %s, want none", h.users())
	}
}

func TestGetSession_TellsAnAdministratorWhyTheyHaveNoSeat(t *testing.T) {
	h := newSeatHarness(t, 1)
	session := func() *pbv1.GetSessionResponse {
		t.Helper()
		response, err := HandleGetSession(asUser("root@example.com", "admins"), h.oidcCfg, h.SessionRegistry, h.limit)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	until := time.Now().Add(ReleaseHold)
	h.access.release("root@example.com", until)
	if got := session(); !got.GetManagement() || got.GetSeatHold().GetUntilUnix() != until.Unix() || got.GetSeatHold().GetFreedBy() != "other-root@example.com" {
		t.Errorf("a freed seat: %+v", got)
	}
	h.access.release("root@example.com", time.Now().Add(-time.Second))
	h.signIn(t, "alice@example.com")
	if got := session(); !got.GetManagement() || got.GetSeatHold() != nil {
		t.Errorf("a full hub: %+v, want no hold", got)
	}
	h.limit = 2
	if got := session(); got.GetManagement() || got.GetSeatHold() != nil {
		t.Errorf("with a seat: %+v", got)
	}
}

func TestGetSession_ABlockedAdministratorGetsNoManagementSession(t *testing.T) {
	h := newSeatHarness(t, 5)
	h.access.block("root@example.com")
	_, err := HandleGetSession(asUser("root@example.com", "admins"), h.oidcCfg, h.SessionRegistry, h.limit)
	if status.Code(err) != codes.PermissionDenied || status.Convert(err).Message() != "blocked by admin" {
		t.Fatalf("GetSession = %v", err)
	}
	h.access.unblock("root@example.com")
	if _, err := HandleGetSession(asUser("root@example.com", "admins"), h.oidcCfg, h.SessionRegistry, h.limit); err != nil {
		t.Fatalf("GetSession after the unblock = %v", err)
	}
}
