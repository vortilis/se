// close_test.go pins CloseSession for remote sessions: on the dedicated
// port-forward runtime a session that no longer exists is reported gone, not
// of the wrong type; on the main Scout the core routes a published
// remote session here, where only its owner closes it, and closes embedded
// sessions itself.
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

func TestCloseSession_RemoteRuntimeReportsGoneSessions(t *testing.T) {
	authority := &fakePortForwardAuthority{TouchFunc: allowTouch}
	deps := newTestDeps(t, testOptions{role: pfconfig.Role, runtime: authorityRuntime(), authority: authority, cache: &fakePolicyCache{}})
	pfs := newRemoteSession(t, session.ModeRemote)
	if err := deps.manager.RegisterAdmitted(context.Background(), pfs, remotepf.Registration{
		NormalizedOwner: "alice@example.test", LeaseID: "lease", AuthorityEpoch: "epoch", OwnerGeneration: 1,
	}); err != nil {
		t.Fatal(err)
	}
	ctx := identity.ContextWithIdentity(context.Background(), "alice@example.test", nil)

	if _, err := deps.core.CloseSession(context.Background(), &pbv1.CloseSessionRequest{SessionId: pfs.ID()}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("close without an owner = %v, want Unauthenticated", err)
	}
	response, err := deps.core.CloseSession(ctx, &pbv1.CloseSessionRequest{SessionId: "pf-never-existed"})
	if err != nil {
		t.Fatal(err)
	}
	if response.Success || response.Message != "session not found or already closed" {
		t.Fatalf("unknown session: %#v", response)
	}

	response, err = deps.core.CloseSession(ctx, &pbv1.CloseSessionRequest{SessionId: pfs.ID()})
	if err != nil || !response.Success {
		t.Fatalf("first close: %#v, %v", response, err)
	}
	response, err = deps.core.CloseSession(ctx, &pbv1.CloseSessionRequest{SessionId: pfs.ID()})
	if err != nil {
		t.Fatal(err)
	}
	if response.Success || response.Message != "session not found or already closed" {
		t.Fatalf("already closed session: %#v", response)
	}
}

func TestCloseSession_MainScoutRoutesRemoteToItsOwnerAndClosesEmbedded(t *testing.T) {
	deps := newTestDeps(t, testOptions{})
	remote := publishRemote(t, deps, "alice@example.test")
	embedded := newRemoteSession(t, session.ModeEmbedded)
	if err := deps.sessions.Register(embedded); err != nil {
		t.Fatal(err)
	}
	bob := identity.ContextWithIdentity(context.Background(), "bob@example.test", nil)
	alice := identity.ContextWithIdentity(context.Background(), "alice@example.test", nil)

	response, err := deps.core.CloseSession(bob, &pbv1.CloseSessionRequest{SessionId: remote.ID()})
	if err != nil || response.Success {
		t.Fatalf("foreign close = %#v, %v; want refused", response, err)
	}
	if !deps.sessions.IsExternal(remote.ID()) {
		t.Fatal("a foreign close withdrew the session")
	}
	response, err = deps.core.CloseSession(alice, &pbv1.CloseSessionRequest{SessionId: remote.ID()})
	if err != nil || !response.Success {
		t.Fatalf("own close = %#v, %v", response, err)
	}
	if deps.sessions.IsExternal(remote.ID()) || deps.manager.IsRemote(remote.ID()) {
		t.Fatal("own close left the session published")
	}
	response, err = deps.core.CloseSession(alice, &pbv1.CloseSessionRequest{SessionId: embedded.ID()})
	if err != nil || !response.Success {
		t.Fatalf("embedded close = %#v, %v", response, err)
	}
	if _, err := deps.sessions.Find(embedded.ID()); err == nil {
		t.Fatal("embedded close left the session registered")
	}
}
