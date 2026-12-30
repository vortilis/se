// list_test.go pins the remote half of ListPortForwardSessions: the caller's
// remote sessions with their helper state, merged by the core service with its
// embedded ones; never another owner's.
package remoteportforward

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
	"vortilis.com/vorpilot/internal/identity"
)

// publishRemote registers a pending remote session of owner in the manager.
func publishRemote(t *testing.T, deps *testDeps, owner string) *session.PortForwardSession {
	t.Helper()
	pfs := newRemoteSession(t, session.ModeRemote)
	if err := deps.manager.RegisterAdmitted(context.Background(), pfs, remotepf.Registration{NormalizedOwner: owner}); err != nil {
		t.Fatal(err)
	}
	return pfs
}

func TestListPortForwardSessions_ExposesRemoteLifecycleState(t *testing.T) {
	// The main Scout's wiring (no authority): its manager publishes without a
	// lease. The scout-pf wiring below only answers the owner check.
	plain := newTestDeps(t, testOptions{})
	pfs := publishRemote(t, plain, "alice@example.test")
	ctx := identity.ContextWithIdentity(context.Background(), "Alice@Example.Test", nil)
	response, err := plain.core.ListPortForwardSessions(ctx, &pbv1.ListPortForwardSessionsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Sessions) != 1 || response.Sessions[0].SessionId != pfs.ID() {
		t.Fatalf("sessions = %#v", response.Sessions)
	}
	if got := response.Sessions[0].RemoteState; got != string(remotepf.StatePending) {
		t.Fatalf("remote_state = %q, want %q", got, remotepf.StatePending)
	}

	// The scout-pf role refuses a caller without an owner identity.
	deps := newTestDeps(t, testOptions{role: pfconfig.Role, runtime: authorityRuntime(),
		authority: &fakePortForwardAuthority{}, cache: &fakePolicyCache{}})
	if _, err := deps.core.ListPortForwardSessions(context.Background(), &pbv1.ListPortForwardSessionsRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("scout-pf list without an owner = %v, want Unauthenticated", err)
	}
}

func TestListPortForwardSessions_MergesEmbeddedAndOnlyTheCallersRemote(t *testing.T) {
	deps := newTestDeps(t, testOptions{})
	alice := publishRemote(t, deps, "alice@example.test")
	publishRemote(t, deps, "bob@example.test")
	embedded := newRemoteSession(t, session.ModeEmbedded)
	if err := deps.sessions.Register(embedded); err != nil {
		t.Fatal(err)
	}
	ctx := identity.ContextWithIdentity(context.Background(), "alice@example.test", nil)
	response, err := deps.core.ListPortForwardSessions(ctx, &pbv1.ListPortForwardSessionsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, info := range response.Sessions {
		got[info.SessionId] = info.RemoteState
	}
	if len(got) != 2 || got[alice.ID()] != string(remotepf.StatePending) {
		t.Fatalf("listed = %v, want alice's remote and the embedded session", got)
	}
	if state, ok := got[embedded.ID()]; !ok || state != "" {
		t.Fatalf("embedded entry = %q, %v", state, ok)
	}
}
