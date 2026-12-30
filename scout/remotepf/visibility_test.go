// visibility_test.go covers the visibility closure of remote port-forwards
// (CloseRemotePortForwardsWhere): only the sessions whose (cluster, creator)
// the predicate rejects are finalized, by the identity
// recorded at registration (the user name as the guard gave it), and an
// attached helper gets the credential-rotation terminal (code and text
// unchanged).
package remotepf

import (
	"context"
	"testing"
	"time"

	scoutv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
)

// hiddenFromDev rejects cluster "prod" for an owner in neither "ops" nor the
// admin group "admins" (the dispatcher decides admin from the groups).
func hiddenFromDev(scope session.SessionScope) bool {
	if scope.ClusterID != "prod" {
		return false
	}
	for _, group := range scope.Owner.Groups {
		if group == "ops" || group == "admins" {
			return false
		}
	}
	return true
}

func TestCloseRemotePortForwardsWhere_UsesTheOwnerIdentityRecordedAtRegistration(t *testing.T) {
	_, manager := newTestManager(t, nil, nil, nil)
	register := func(cluster string, registration Registration) string {
		pfs := newRemoteSession(t, cluster)
		if err := manager.register(pfs, registration); err != nil {
			t.Fatal(err)
		}
		return pfs.ID()
	}
	groups := []string{"dev"}
	alice := register("prod", Registration{NormalizedOwner: "alice@test", OwnerGroups: groups})
	staying := []string{
		register("staging", Registration{NormalizedOwner: "alice@test", OwnerGroups: []string{"dev"}}),
		register("prod", Registration{NormalizedOwner: "bob@test", OwnerGroups: []string{"ops"}}),
		register("prod", Registration{NormalizedOwner: "root@test", OwnerGroups: []string{"admins"}}),
	}
	groups[0] = "ops" // the record keeps its own copy of the groups

	var seen []session.SessionScope
	n := manager.CloseRemotePortForwardsWhere(func(scope session.SessionScope) bool {
		seen = append(seen, scope)
		return hiddenFromDev(scope)
	})
	if n != 1 || len(seen) != 4 {
		t.Fatalf("closed %d of %d seen, want 1 of 4", n, len(seen))
	}
	if manager.IsRemote(alice) {
		t.Fatal("the invisible port-forward is still registered")
	}
	for _, id := range staying {
		if !manager.IsRemote(id) {
			t.Fatalf("%s must stay open", id)
		}
	}
	waitPFCondition(t, func() bool { return !manager.finalizingRecord(alice) })
	for _, id := range staying {
		<-manager.Finalize(id, session.FinalizeReasonShutdown).Done
	}
	if manager.CloseRemotePortForwardsWhere(nil) != 0 {
		t.Fatal("nil predicate must close nothing")
	}
	var nilManager *Manager
	if nilManager.CloseRemotePortForwardsWhere(hiddenFromDev) != 0 {
		t.Fatal("nil manager must close nothing")
	}
}

// The closures see the owner's user name as the guard gave it (the owner's
// UserGroups object is asked by it), the normalized owner where none was given;
// a name that is not the normalized owner's is refused.
func TestCloseRemotePortForwardsWhere_SeesTheOwnersUserNameAsGiven(t *testing.T) {
	_, manager := newTestManager(t, nil, nil, nil)
	given := newRemoteSession(t, "prod")
	if err := manager.register(given, Registration{NormalizedOwner: "alice@test", OwnerUser: "Alice@Test"}); err != nil {
		t.Fatal(err)
	}
	normalized := newRemoteSession(t, "prod")
	if err := manager.register(normalized, Registration{NormalizedOwner: "bob@test"}); err != nil {
		t.Fatal(err)
	}
	if err := manager.register(newRemoteSession(t, "prod"), Registration{NormalizedOwner: "carol@test", OwnerUser: "mallory@test"}); err == nil {
		t.Fatal("a user name other than the normalized owner's registered")
	}
	owners := map[string]bool{}
	manager.CloseRemotePortForwardsWhere(func(scope session.SessionScope) bool {
		owners[scope.Owner.User] = true
		return false
	})
	if len(owners) != 2 || !owners["Alice@Test"] || !owners["bob@test"] {
		t.Fatalf("owners seen = %v, want Alice@Test and bob@test", owners)
	}
	for _, id := range []string{given.ID(), normalized.ID()} {
		<-manager.Finalize(id, session.FinalizeReasonShutdown).Done
	}
}

func TestCloseRemotePortForwardsWhere_AttachedHelperGetsTheCredentialRotationTerminal(t *testing.T) {
	runtime := pfconfig.Default()
	// Far above the 1s wait below (see lockCheckingPFStream).
	runtime.DataPlane.TerminalNotifyTimeout = 5 * time.Second
	sessions, manager := newTestManager(t, runtime, nil, nil)
	pfs := newRemoteSession(t, "prod")
	if err := manager.register(pfs, Registration{NormalizedOwner: "alice@test", OwnerGroups: []string{"dev"}}); err != nil {
		t.Fatal(err)
	}
	attachment, err := manager.Claim(context.Background(), pfs.ID())
	if err != nil {
		t.Fatal(err)
	}
	base := newTestPFStream()
	stream := &lockCheckingPFStream{base: base, manager: manager, sessions: sessions, terminalSeen: make(chan *scoutv1.PortForwardTerminalError, 1)}
	handlerDone := make(chan struct{})
	go func() {
		_ = attachment.Serve(stream)
		manager.ObserveAttachmentReturn(attachment)
		close(handlerDone)
	}()
	base.recv <- clientHello()
	if hello := waitPFMessage(t, base.sent); hello.GetServerHello() == nil {
		t.Fatalf("first server message = %#v, want ServerHello", hello)
	}

	if n := manager.CloseRemotePortForwardsWhere(hiddenFromDev); n != 1 {
		t.Fatalf("closed %d, want 1", n)
	}
	select {
	case terminal := <-stream.terminalSeen:
		if terminal.GetCode() != scoutv1.PortForwardTerminalErrorCode_PORT_FORWARD_TERMINAL_ERROR_CODE_SESSION_CLOSED ||
			terminal.GetMessage() != "cluster access changed or became unavailable; create a new port forward" {
			t.Fatalf("terminal = %#v, want the credential-rotation SESSION_CLOSED", terminal)
		}
	case <-time.After(time.Second):
		t.Fatal("the attached helper was not notified")
	}
	select {
	case <-handlerDone:
	case <-time.After(time.Second):
		t.Fatal("the Attach handler did not finish")
	}
	base.cancel()
}

// Helpers that stopped reading cost one wait together: one after another, they
// would keep the port forwards of everyone else open.
func TestCloseRemotePortForwardsWhere_StuckHelpersDoNotAddUp(t *testing.T) {
	const helpers = 8
	runtime := pfconfig.Default()
	runtime.DataPlane.HandshakeTimeout = 10 * time.Second
	runtime.DataPlane.TerminalNotifyTimeout = 500 * time.Millisecond
	_, manager := newTestManager(t, runtime, nil, nil)
	for range helpers {
		pfs := newRemoteSession(t, "prod")
		if err := manager.register(pfs, Registration{NormalizedOwner: "alice@test", OwnerGroups: []string{"dev"}}); err != nil {
			t.Fatal(err)
		}
		attachment, err := manager.Claim(context.Background(), pfs.ID())
		if err != nil {
			t.Fatal(err)
		}
		stream := newBlockedPFStream(true)
		t.Cleanup(stream.cancel)
		stream.recv <- clientHello()
		go func() {
			_ = attachment.Serve(stream)
			manager.ObserveAttachmentReturn(attachment)
		}()
		select {
		case <-stream.sendEntered:
		case <-time.After(5 * time.Second):
			t.Fatal("the helper's stream did not block")
		}
	}
	started := time.Now()
	if n := manager.CloseRemotePortForwardsWhere(hiddenFromDev); n != helpers {
		t.Fatalf("closed %d, want %d", n, helpers)
	}
	if took := time.Since(started); took > helpers/2*runtime.DataPlane.TerminalNotifyTimeout {
		t.Fatalf("closing %d stuck port forwards took %s", helpers, took)
	}
}
