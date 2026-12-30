// request_test.go — finding a pending remote port-forward by its creating
// request's idempotency key.
package remotepf

import (
	"context"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
)

func registerRequestTestSession(t *testing.T, manager *Manager, owner, key string) *session.PortForwardSession {
	t.Helper()
	pfs := newRemoteSession(t, "c")
	if err := manager.register(pfs, Registration{
		NormalizedOwner: owner,
		Request:         Request{Key: key, Fingerprint: "fp-" + owner},
	}); err != nil {
		t.Fatal(err)
	}
	return pfs
}

func TestPendingByRequest_FindsOnlyTheOwnersPendingSession(t *testing.T) {
	_, manager := newTestManager(t, nil, nil, nil)
	pfs := registerRequestTestSession(t, manager, "alice@example.test", "key-1")
	other := registerRequestTestSession(t, manager, "bob@example.test", "key-2")

	pending, ok := manager.PendingByRequest("Alice@Example.test", "key-1")
	if !ok || pending.Session != pfs || pending.Fingerprint != "fp-alice@example.test" {
		t.Fatalf("lookup = %#v, %v", pending, ok)
	}
	timeout := pfconfig.Default().DataPlane.PendingAttachTimeout
	if pending.Remaining <= 0 || pending.Remaining > timeout {
		t.Fatalf("remaining = %v, want (0, %v]", pending.Remaining, timeout)
	}

	for _, miss := range []struct{ owner, key string }{
		{"bob@example.test", "key-1"},   // the key is per owner
		{"alice@example.test", "key-2"}, // another owner's key
		{"alice@example.test", ""},      // no key never matches
		{"", "key-1"},
	} {
		if _, ok := manager.PendingByRequest(miss.owner, miss.key); ok {
			t.Fatalf("lookup(%q, %q) found a session", miss.owner, miss.key)
		}
	}
	manager.Finalize(pfs.ID(), session.FinalizeReasonUserClose)
	manager.Finalize(other.ID(), session.FinalizeReasonUserClose)
}

func TestPendingByRequest_NoKeyRegistrationIsNeverFound(t *testing.T) {
	_, manager := newTestManager(t, nil, nil, nil)
	pfs := registerRequestTestSession(t, manager, "alice@example.test", "")

	if _, ok := manager.PendingByRequest("alice@example.test", ""); ok {
		t.Fatal("a session created without a key was found")
	}
	manager.Finalize(pfs.ID(), session.FinalizeReasonUserClose)
}

// A repeat after the helper attached is a new attempt: the key only stands for
// the session while it waits.
func TestPendingByRequest_ReleasedByClaim(t *testing.T) {
	_, manager := newTestManager(t, nil, nil, nil)
	pfs := registerRequestTestSession(t, manager, "alice@example.test", "key-1")

	if _, err := manager.Claim(context.Background(), pfs.ID()); err != nil {
		t.Fatal(err)
	}
	if _, ok := manager.PendingByRequest("alice@example.test", "key-1"); ok {
		t.Fatal("a claimed session is still found by its key")
	}
	manager.Finalize(pfs.ID(), session.FinalizeReasonUserClose)
}

func TestPendingByRequest_ReleasedByFinalize(t *testing.T) {
	_, manager := newTestManager(t, nil, nil, nil)
	pfs := registerRequestTestSession(t, manager, "alice@example.test", "key-1")

	<-manager.Finalize(pfs.ID(), session.FinalizeReasonUserClose).Done
	if _, ok := manager.PendingByRequest("alice@example.test", "key-1"); ok {
		t.Fatal("a finalized session is still found by its key")
	}
}

// A credential rotation fences its sessions, then finalizes them one by one;
// in between the record is still published and pending. A repeat must not be
// handed such a session — it creates and gets the rotation's answer. (The
// shutdown half of the same guard is session.ExternalAdmissionLive's test.)
func TestPendingByRequest_NotHandedOutOnceARotationCoversIt(t *testing.T) {
	sessions, manager := newTestManager(t, nil, nil, nil)
	admission := sessions.BeginSessionAdmission("rc-agent")
	pfs := newRemoteSession(t, "rc-agent")
	err := manager.register(pfs, Registration{
		NormalizedOwner: "alice@example.test", Admission: admission,
		Request: Request{Key: "key-1", Fingerprint: "fp"},
	})
	admission.Release()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := manager.PendingByRequest("alice@example.test", "key-1"); !ok {
		t.Fatal("precondition: the fenced-cluster session is found before the rotation")
	}

	sessions.FenceClusterSessions("rc-agent")
	if _, ok := manager.PendingByRequest("alice@example.test", "key-1"); ok {
		t.Fatal("a session the rotation covers was handed to a repeat")
	}
	manager.Finalize(pfs.ID(), session.FinalizeReasonCredentialRotation)
}

// The deadline is checked on its own: between the end of the wait and the
// timer's finalization, the session must not be handed out with no time left.
func TestPendingByRequest_PastDeadlineIsNotFound(t *testing.T) {
	_, manager := newTestManager(t, nil, nil, nil)
	pfs := registerRequestTestSession(t, manager, "alice@example.test", "key-1")

	manager.mu.Lock()
	manager.records[pfs.ID()].pendingDeadline = time.Now().Add(-time.Millisecond)
	manager.mu.Unlock()
	if _, ok := manager.PendingByRequest("alice@example.test", "key-1"); ok {
		t.Fatal("a session past its pending deadline was found")
	}
	manager.Finalize(pfs.ID(), session.FinalizeReasonUserClose)
}
