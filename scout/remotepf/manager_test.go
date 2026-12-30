// manager_test.go verifies Manager: owner isolation, atomic helper claims,
// authority-fenced publication, reconcile and touch ordering, admission limits,
// the terminal path driven by the session manager (rotation, reaper) and the
// bounded shutdown.
package remotepf

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	scoutv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/core/session"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
)

// lockCheckingPFStream proves a terminal frame is sent with neither the
// manager's lock nor the session manager's held: each would block Send.
type lockCheckingPFStream struct {
	base         *testPFStream
	manager      *Manager
	sessions     *session.SessionManager
	terminalSeen chan *scoutv1.PortForwardTerminalError
}

func (s *lockCheckingPFStream) Context() context.Context { return s.base.Context() }
func (s *lockCheckingPFStream) Recv() (*scoutv1.PortForwardData, error) {
	return s.base.Recv()
}
func (s *lockCheckingPFStream) Send(message *scoutv1.PortForwardData) error {
	if terminal := message.GetTerminalError(); terminal != nil {
		s.manager.mu.Lock()
		s.manager.mu.Unlock()
		s.sessions.ConfigureShutdownTimeout(0) // takes the session manager's lock; 0 changes nothing
		select {
		case s.terminalSeen <- terminal:
		default:
		}
	}
	return s.base.Send(message)
}

// authorityRuntime is a runtime that passes the scout-pf validation New
// applies with a policy cache.
func authorityRuntime() *pfconfig.Config {
	runtime := pfconfig.Default()
	runtime.Authority.Address = "authority.example.test:50052"
	runtime.Authority.CAFile = "ca.pem"
	runtime.Authority.TLSServerName = "authority.example.test"
	runtime.Authority.TokenFile = "token"
	return runtime
}

func recordAuthority(r *record) (lease, epoch string, generation, version uint64) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.leaseID, r.authorityEpoch, r.ownerGeneration, r.authorityVersion
}

// injectAttachment marks a record attached with an attachment over t, as Claim
// does, without counting a handler (no transport observation follows).
func injectAttachment(m *Manager, id string, t target) *Attachment {
	r := m.testRecord(id)
	attachment := newAttachment(r.ctx, t, m.runtime.DataPlane, func(context.Context) error { return nil })
	r.mu.Lock()
	r.attachment = attachment
	r.state = StateAttached
	r.mu.Unlock()
	return attachment
}

func TestManager_TouchDenialCannotFinalizeReconciledLease(t *testing.T) {
	requested := make(chan struct{})
	releaseResponse := make(chan struct{})
	var sessionID atomic.Value
	authority := &FakeAuthorityClient{
		TouchFunc: func(_ context.Context, request *controlv1.TouchPortForwardsRequest) (*controlv1.TouchPortForwardsResponse, error) {
			if request.GetAuthorityEpoch() != "epoch-1" || len(request.GetLeases()) != 1 {
				t.Errorf("unexpected touch request: %#v", request)
			}
			close(requested)
			<-releaseResponse
			return &controlv1.TouchPortForwardsResponse{AuthorityEpoch: "epoch-1", Leases: []*controlv1.PortForwardLeaseStatus{{
				SessionId: sessionID.Load().(string), LeaseId: "lease-1", OwnerGeneration: 1,
				Decision: controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY,
			}}}, nil
		},
	}
	sessions, manager := newTestManager(t, nil, nil, authority)
	pfs := newRemoteSession(t, "c")
	sessionID.Store(pfs.ID())
	if err := manager.register(pfs, Registration{
		NormalizedOwner: "alice@example.test", LeaseID: "lease-1", AuthorityEpoch: "epoch-1", OwnerGeneration: 1,
	}); err != nil {
		t.Fatal(err)
	}
	touchDone := make(chan error, 1)
	go func() { touchDone <- manager.TouchPortForwards(context.Background(), "epoch-1") }()
	<-requested
	if err := manager.ApplyPortForwardReconcile(&controlv1.ReconcilePortForwardsResponse{
		AuthorityEpoch: "epoch-2", SnapshotSequence: 2,
		Sessions: []*controlv1.ReconcilePortForwardDecision{{SessionId: pfs.ID(), LeaseId: "lease-2", OwnerGeneration: 2, Decision: controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW}},
	}); err != nil {
		t.Fatal(err)
	}
	close(releaseResponse)
	if err := <-touchDone; err != nil {
		t.Fatal(err)
	}
	if _, err := sessions.Find(pfs.ID()); err != nil {
		t.Fatalf("stale denial finalized new lease: %v", err)
	}
	if _, epoch, generation, _ := recordAuthority(manager.testRecord(pfs.ID())); generation != 2 || epoch != "epoch-2" {
		t.Fatalf("authority = (%d, %q), want (2, epoch-2)", generation, epoch)
	}
	<-manager.Finalize(pfs.ID(), session.FinalizeReasonShutdown).Done
}

func TestManager_ReconcileRejectsRetiredEpochAndOldSequence(t *testing.T) {
	_, manager := newTestManager(t, nil, nil, nil)
	pfs := newRemoteSession(t, "c")
	if err := manager.register(pfs, Registration{NormalizedOwner: "alice@example.test", LeaseID: "original", AuthorityEpoch: "admit"}); err != nil {
		t.Fatal(err)
	}
	apply := func(epoch string, sequence uint64, lease string) {
		t.Helper()
		if err := manager.ApplyPortForwardReconcile(&controlv1.ReconcilePortForwardsResponse{
			AuthorityEpoch: epoch, SnapshotSequence: sequence,
			Sessions: []*controlv1.ReconcilePortForwardDecision{{SessionId: pfs.ID(), LeaseId: lease, Decision: controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	apply("epoch-a", 4, "lease-a4")
	apply("epoch-a", 3, "stale-sequence")
	apply("epoch-b", 1, "lease-b1")
	apply("epoch-a", 9, "retired-epoch")
	if lease, epoch, _, _ := recordAuthority(manager.testRecord(pfs.ID())); epoch != "epoch-b" || lease != "lease-b1" {
		t.Fatalf("final authority = epoch %q lease %q", epoch, lease)
	}
	<-manager.Finalize(pfs.ID(), session.FinalizeReasonShutdown).Done
}

func TestManager_SameSequenceReconcileAppliesNewLeaseIdempotently(t *testing.T) {
	_, manager := newTestManager(t, nil, nil, nil)
	pfs := newRemoteSession(t, "c")
	if err := manager.register(pfs, Registration{NormalizedOwner: "alice@example.test", LeaseID: "original", AuthorityEpoch: "admit", OwnerGeneration: 1}); err != nil {
		t.Fatal(err)
	}
	apply := func(lease string) {
		t.Helper()
		if err := manager.ApplyPortForwardReconcile(&controlv1.ReconcilePortForwardsResponse{
			AuthorityEpoch: "epoch", SnapshotSequence: 7,
			Sessions: []*controlv1.ReconcilePortForwardDecision{{SessionId: pfs.ID(), LeaseId: lease, OwnerGeneration: 1, Decision: controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	r := manager.testRecord(pfs.ID())
	apply("lease-a")
	_, _, _, firstVersion := recordAuthority(r)
	apply("lease-b")
	lease, _, _, replacementVersion := recordAuthority(r)
	if lease != "lease-b" || replacementVersion <= firstVersion {
		t.Fatalf("same-sequence replacement lease=%q version=%d first=%d", lease, replacementVersion, firstVersion)
	}
	apply("lease-b")
	if _, _, _, version := recordAuthority(r); version != replacementVersion {
		t.Fatalf("identical reconcile advanced version: got %d want %d", version, replacementVersion)
	}
	<-manager.Finalize(pfs.ID(), session.FinalizeReasonShutdown).Done
}

func TestManager_AdmittedRegistrationPublishesInsideCacheBarrier(t *testing.T) {
	var manager *Manager
	insideBarrier := false
	var publishedID string
	authority := &FakeAuthorityClient{TouchFunc: func(_ context.Context, request *controlv1.TouchPortForwardsRequest) (*controlv1.TouchPortForwardsResponse, error) {
		lease := request.GetLeases()[0]
		return &controlv1.TouchPortForwardsResponse{AuthorityEpoch: request.GetAuthorityEpoch(), Leases: []*controlv1.PortForwardLeaseStatus{{
			SessionId: lease.GetSessionId(), LeaseId: lease.GetLeaseId(), OwnerGeneration: lease.GetOwnerGeneration(),
			Decision: controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW,
		}}}, nil
	}}
	cache := &FakePolicyCache{ValidateAndPublishFunc: func(_ context.Context, check NewOperationCheck, validate, publish func() error) error {
		if check.Operation != NewOperationAdmittedCreate || check.AuthorityEpoch != "epoch" || check.OwnerGeneration != 4 {
			t.Errorf("admitted check = %#v", check)
		}
		if err := validate(); err != nil {
			return err
		}
		insideBarrier = true
		err := publish()
		if !manager.IsRemote(publishedID) {
			t.Error("manager publication did not occur inside cache barrier")
		}
		insideBarrier = false
		return err
	}}
	sessions, m := newTestManager(t, authorityRuntime(), cache, authority)
	manager = m
	pfs := newRemoteSession(t, "c")
	publishedID = pfs.ID()
	if err := manager.RegisterAdmitted(context.Background(), pfs, Registration{
		NormalizedOwner: "alice@example.test", LeaseID: "lease", AuthorityEpoch: "epoch", OwnerGeneration: 4,
	}); err != nil {
		t.Fatal(err)
	}
	if insideBarrier {
		t.Fatal("cache barrier remained active")
	}
	if !sessions.IsExternal(pfs.ID()) {
		t.Fatal("admitted session was not published as external")
	}
	<-manager.Finalize(pfs.ID(), session.FinalizeReasonShutdown).Done
}

func TestManager_AdmittedRegistrationBoundsAuthorityFence(t *testing.T) {
	runtime := authorityRuntime()
	runtime.Authority.RPCTimeout = 20 * time.Millisecond
	authority := &FakeAuthorityClient{TouchFunc: func(ctx context.Context, _ *controlv1.TouchPortForwardsRequest) (*controlv1.TouchPortForwardsResponse, error) {
		<-ctx.Done()
		return nil, context.Cause(ctx)
	}}
	sessions, manager := newTestManager(t, runtime, &FakePolicyCache{}, authority)
	pfs := newRemoteSession(t, "c")
	started := time.Now()
	err := manager.RegisterAdmitted(context.Background(), pfs, Registration{
		NormalizedOwner: "alice@example.test", LeaseID: "lease", AuthorityEpoch: "epoch", OwnerGeneration: 4,
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("admitted registration error = %v, want deadline exceeded", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("authority fence exceeded bounded RPC timeout: %s", elapsed)
	}
	if manager.IsRemote(pfs.ID()) || sessions.IsExternal(pfs.ID()) {
		t.Fatal("timed-out authority fence published the session")
	}
}

func TestManager_TouchRepairsMissedOwnerGenerationRevoke(t *testing.T) {
	var sessionID atomic.Value
	authority := &FakeAuthorityClient{
		TouchFunc: func(context.Context, *controlv1.TouchPortForwardsRequest) (*controlv1.TouchPortForwardsResponse, error) {
			return &controlv1.TouchPortForwardsResponse{AuthorityEpoch: "epoch", Leases: []*controlv1.PortForwardLeaseStatus{{
				SessionId: sessionID.Load().(string), LeaseId: "lease", OwnerGeneration: 2,
				Decision: controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY,
			}}}, nil
		},
	}
	sessions, manager := newTestManager(t, nil, nil, authority)
	pfs := newRemoteSession(t, "c")
	sessionID.Store(pfs.ID())
	if err := manager.register(pfs, Registration{NormalizedOwner: "alice@example.test", LeaseID: "lease", AuthorityEpoch: "epoch", OwnerGeneration: 1}); err != nil {
		t.Fatal(err)
	}
	if err := manager.TouchPortForwards(context.Background(), "epoch"); err != nil {
		t.Fatal(err)
	}
	if _, err := sessions.Find(pfs.ID()); err == nil {
		t.Fatal("authoritative newer owner generation denial did not finalize session")
	}
}

func TestManager_ShutdownReportsTimedOutOwnedWorkAndRecovers(t *testing.T) {
	runtime := pfconfig.Default()
	runtime.DataPlane.JoinTimeout = 20 * time.Millisecond
	_, manager := newTestManager(t, runtime, nil, nil)
	pfs := registerRemote(t, manager, "c", "alice@example.test")
	attachment := injectAttachment(manager, pfs.ID(), newFakeTarget(pfs.ID()))
	attachment.connectionWG.Add(1)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := manager.Shutdown(shutdownCtx); err == nil || !strings.Contains(err.Error(), "owned work did not stop") {
		t.Fatalf("Shutdown error = %v", err)
	}
	if !manager.finalizingRecord(pfs.ID()) {
		t.Fatal("timed-out finalizing record was deleted before owned work exited")
	}

	attachment.connectionWG.Done()
	waitPFCondition(t, func() bool { return !manager.finalizingRecord(pfs.ID()) })
	if err := manager.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Shutdown after owned work exit = %v", err)
	}
}

func TestManager_ShutdownTracksCancellationIgnoringTunnelSetup(t *testing.T) {
	runtime := pfconfig.Default()
	runtime.DataPlane.CloseTimeout = 20 * time.Millisecond
	runtime.DataPlane.JoinTimeout = 20 * time.Millisecond
	_, manager := newTestManager(t, runtime, nil, nil)
	pfs := registerRemote(t, manager, "c", "alice@example.test")
	entered, release := make(chan struct{}), make(chan struct{})
	stuck := newFakeTarget(pfs.ID())
	stuck.open = func(context.Context, uint64) (tunnelConn, error) {
		close(entered)
		<-release // ignores cancellation, like a custom Dial
		return nil, errors.New("setup aborted")
	}
	attachment := injectAttachment(manager, pfs.ID(), stuck)
	go func() {
		for range attachment.controlQueue {
		}
	}()
	if err := attachment.open(1, &scoutv1.PortForwardOpen{State: scoutv1.PortForwardOpenState_PORT_FORWARD_OPEN_STATE_REQUEST, Nonce: []byte("nonce")}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("connection setup was not entered")
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := manager.Shutdown(shutdownCtx); err == nil || !strings.Contains(err.Error(), "owned work did not stop") {
		t.Fatalf("Shutdown error = %v", err)
	}
	close(release)
	waitPFCondition(t, func() bool { return !manager.finalizingRecord(pfs.ID()) })
	if err := manager.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Shutdown after setup exit = %v", err)
	}
}

func TestManager_AdmissionLimitsAreAtomic(t *testing.T) {
	for _, test := range []struct {
		name         string
		maxRemote    int
		maxOwner     int
		ownerFor     func(int) string
		wantAccepted int
		limitError   error
	}{
		{name: "global", maxRemote: 3, maxOwner: 3, ownerFor: func(i int) string { return fmt.Sprintf("owner-%d@example.test", i) }, wantAccepted: 3, limitError: ErrSessionLimit},
		{name: "per-owner", maxRemote: 20, maxOwner: 2, ownerFor: func(int) string { return "same@example.test" }, wantAccepted: 2, limitError: ErrOwnerLimit},
	} {
		t.Run(test.name, func(t *testing.T) {
			runtime := pfconfig.Default()
			runtime.DataPlane.MaxRemoteSessions = test.maxRemote
			runtime.DataPlane.MaxSessionsPerOwner = test.maxOwner
			sessions, manager := newTestManager(t, runtime, nil, nil)

			const contenders = 20
			type result struct {
				id  string
				err error
			}
			results := make(chan result, contenders)
			var workers sync.WaitGroup
			for i := range contenders {
				pfs := newRemoteSession(t, "c")
				workers.Add(1)
				go func() {
					defer workers.Done()
					results <- result{id: pfs.ID(), err: manager.register(pfs, Registration{NormalizedOwner: test.ownerFor(i)})}
				}()
			}
			workers.Wait()
			close(results)

			accepted := make([]string, 0, test.wantAccepted)
			for outcome := range results {
				if outcome.err == nil {
					accepted = append(accepted, outcome.id)
				} else if !errors.Is(outcome.err, test.limitError) {
					t.Fatalf("registration %s error = %v", outcome.id, outcome.err)
				}
			}
			if len(accepted) != test.wantAccepted {
				t.Fatalf("accepted %d of %d, want %d", len(accepted), contenders, test.wantAccepted)
			}
			if stored := len(manager.SnapshotActivePortForwards()); stored != test.wantAccepted {
				t.Fatalf("stored %d remote sessions, want %d", stored, test.wantAccepted)
			}
			if published := sessions.CountByType(session.SessionTypePortForward); published != test.wantAccepted {
				t.Fatalf("published %d sessions, want %d", published, test.wantAccepted)
			}
			for _, id := range accepted {
				<-manager.Finalize(id, session.FinalizeReasonShutdown).Done
			}
			if remaining := len(manager.SnapshotActivePortForwards()); remaining != 0 {
				t.Fatalf("remote sessions retained after finalize: %d", remaining)
			}
			replacement := registerRemote(t, manager, "c", test.ownerFor(0))
			<-manager.Finalize(replacement.ID(), session.FinalizeReasonShutdown).Done
		})
	}
}

func TestManager_CloseSessionsForClusterBeforeFinalizesOnlyOld(t *testing.T) {
	sessions, manager := newTestManager(t, nil, nil, nil)
	old := registerRemote(t, manager, "rc-agent", "alice@example.test")
	time.Sleep(5 * time.Millisecond)
	cutoff := time.Now()
	time.Sleep(5 * time.Millisecond)
	fresh := registerRemote(t, manager, "rc-agent", "alice@example.test")
	if err := sessions.CloseSessionsForClusterBefore("rc-agent", cutoff); err != nil {
		t.Fatal(err)
	}
	if _, err := sessions.Find(old.ID()); err == nil {
		t.Fatal("old port-forward remained available after rotation")
	}
	if _, err := sessions.Find(fresh.ID()); err != nil {
		t.Fatal("new port-forward was closed by delayed rotation")
	}
	waitPFCondition(t, func() bool { return !manager.finalizingRecord(old.ID()) })
	<-manager.Finalize(fresh.ID(), session.FinalizeReasonShutdown).Done
}

func TestManager_CredentialRotationNotifiesAttachedPortForward(t *testing.T) {
	runtime := pfconfig.Default()
	// Far above the 1s wait below: a terminal frame sent under a lock the
	// stream's Send takes would block until this timeout and fail the wait.
	runtime.DataPlane.TerminalNotifyTimeout = 5 * time.Second
	sessions, manager := newTestManager(t, runtime, nil, nil)
	pfs := registerRemote(t, manager, "rc-agent", "alice@example.test")
	time.Sleep(5 * time.Millisecond)
	cutoff := time.Now()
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
	if err := sessions.CloseSessionsForClusterBefore("rc-agent", cutoff); err != nil {
		t.Fatal(err)
	}
	select {
	case terminal := <-stream.terminalSeen:
		if terminal.GetCode() != scoutv1.PortForwardTerminalErrorCode_PORT_FORWARD_TERMINAL_ERROR_CODE_SESSION_CLOSED || terminal.GetMessage() != "cluster access changed or became unavailable; create a new port forward" {
			t.Fatalf("credential-rotation terminal = %#v", terminal)
		}
	case <-time.After(time.Second):
		t.Fatal("rotation did not notify attached port-forward")
	}
	select {
	case <-handlerDone:
	case <-time.After(time.Second):
		t.Fatal("rotation did not finish Attach handler")
	}
	base.cancel()
}

func TestManager_OwnerIsolation(t *testing.T) {
	sessions, manager := newTestManager(t, nil, nil, nil)
	alice := registerRemote(t, manager, "c", "alice@example.test")
	bob := registerRemote(t, manager, "c", "bob@example.test")
	embedded, err := session.NewPortForwardSession(context.Background(), &session.PortForwardConfig{
		ClusterName: "c", Namespace: "default", PodName: "pod", PodPort: 80, Mode: session.ModeEmbedded,
		Clientset: fake.NewClientset(), RestConfig: &rest.Config{Host: "https://kubernetes.invalid"}, Logger: testLogger(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sessions.Register(embedded); err != nil {
		t.Fatal(err)
	}

	listed := manager.ListForOwner(" ALICE@EXAMPLE.TEST ")
	if len(listed) != 1 || listed[0].Session.ID() != alice.ID() || listed[0].State != StatePending {
		t.Fatalf("alice list = %#v", listed)
	}
	if listed := manager.ListForOwner(""); len(listed) != 0 {
		t.Fatalf("an empty owner listed %d sessions", len(listed))
	}
	if err := manager.CloseForOwner(bob.ID(), "alice@example.test"); err == nil {
		t.Fatal("foreign close succeeded")
	}
	if err := manager.CloseForOwner(bob.ID(), ""); err == nil {
		t.Fatal("close without an owner succeeded")
	}
	if _, err := sessions.Find(bob.ID()); err != nil {
		t.Fatalf("foreign session mutated: %v", err)
	}
	if err := manager.CloseForOwner(embedded.ID(), "alice@example.test"); err == nil {
		t.Fatal("closing an embedded session through the remote owner succeeded")
	}
	if _, err := sessions.Find(embedded.ID()); err != nil {
		t.Fatalf("embedded session mutated: %v", err)
	}
	if err := manager.CloseForOwner(alice.ID(), "alice@example.test"); err != nil {
		t.Fatalf("own close: %v", err)
	}
	if _, err := sessions.Find(alice.ID()); err == nil {
		t.Fatal("own close left the session published")
	}
	<-manager.Finalize(bob.ID(), session.FinalizeReasonShutdown).Done
	_ = sessions.Unregister(embedded.ID())
}

func TestManager_HelperClaimIsAtomic(t *testing.T) {
	_, manager := newTestManager(t, nil, nil, nil)
	pfs := registerRemote(t, manager, "c", "alice@example.test")

	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := manager.Claim(context.Background(), pfs.ID())
			results <- err
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("successful helper claims = %d, want 1", successes)
	}
	manager.Finalize(pfs.ID(), session.FinalizeReasonShutdown)
}

func TestManager_FinalizeSharesDoneWhileInFlight(t *testing.T) {
	sessions, manager := newTestManager(t, nil, nil, nil)
	pfs := registerRemote(t, manager, "c", "alice@example.test")

	first := manager.Finalize(pfs.ID(), session.FinalizeReasonUserClose)
	second := manager.Finalize(pfs.ID(), session.FinalizeReasonShutdown)
	if !first.Started || second.Started {
		t.Fatalf("finalization starts = (%v, %v), want (true, false)", first.Started, second.Started)
	}
	if first.Done != second.Done {
		t.Fatal("repeated finalization did not return the stable Done channel")
	}
	if sessions.IsExternal(pfs.ID()) {
		t.Fatal("finalization did not unpublish the session before returning")
	}
	select {
	case <-first.Done:
	case <-time.After(time.Second):
		t.Fatal("finalization did not complete")
	}
	third := manager.Finalize(pfs.ID(), session.FinalizeReasonShutdown)
	select {
	case <-third.Done:
	default:
		t.Fatal("completed finalization did not return an already-closed Done channel")
	}
}

func TestManager_ShutdownWaitsForPhaseTwoTransport(t *testing.T) {
	_, manager := newTestManager(t, nil, nil, nil)
	pfs := registerRemote(t, manager, "c", "alice@example.test")
	attachment, err := manager.Claim(context.Background(), pfs.ID())
	if err != nil {
		t.Fatal(err)
	}
	stream := newBlockedPFStream(false)
	stream.recv <- clientHello()
	handlerDone := make(chan struct{})
	go func() {
		_ = attachment.Serve(stream)
		close(handlerDone)
	}()
	select {
	case <-stream.sendEntered:
	case <-time.After(time.Second):
		t.Fatal("server handshake was not sent")
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), time.Second)
	defer shutdownCancel()
	shutdownDone := make(chan error, 1)
	go func() { shutdownDone <- manager.Shutdown(shutdownCtx) }()
	select {
	case <-handlerDone:
	case <-time.After(time.Second):
		t.Fatal("phase one did not return the handler")
	}
	select {
	case err := <-shutdownDone:
		t.Fatalf("shutdown returned before phase-two observation: %v", err)
	default:
	}
	manager.ObserveAttachmentReturn(attachment)
	stream.cancel()
	select {
	case err := <-shutdownDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("shutdown did not finish after transport teardown")
	}
	if err := manager.register(newRemoteSession(t, "c"), Registration{NormalizedOwner: "alice@example.test"}); !errors.Is(err, session.ErrShuttingDown) {
		t.Fatalf("registration after Shutdown = %v, want ErrShuttingDown", err)
	}
}

// startReaper runs the session manager's reaper on a fast tick with the
// legacy drain set long, so a remote reap that waited for it would show.
func startReaper(t *testing.T, sessions *session.SessionManager) *config.SessionsConfig {
	t.Helper()
	cfg := &config.SessionsConfig{
		PfIdleTTL: 50 * time.Millisecond, PfAutoCloseEnabled: true,
		ReaperInterval: 10 * time.Millisecond, ReapDrainDelay: 750 * time.Millisecond,
	}
	ctx, cancel := context.WithCancel(context.Background())
	sessions.Start(ctx, cfg, testLogger(t))
	t.Cleanup(func() { cancel(); sessions.Stop() })
	return cfg
}

func TestManager_ReaperFinalizesWithoutLegacyDrainOrLocks(t *testing.T) {
	runtime := pfconfig.Default()
	runtime.DataPlane.TerminalNotifyTimeout = 500 * time.Millisecond
	sessions, manager := newTestManager(t, runtime, nil, nil)
	pfs := registerRemote(t, manager, "c", "alice@example.test")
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

	var legacyHookCalls atomic.Int32
	sessions.SetNotifyHook(func(session.Session, string) { legacyHookCalls.Add(1) })
	time.Sleep(60 * time.Millisecond) // idle past PfIdleTTL before the reaper starts
	started := time.Now()
	cfg := startReaper(t, sessions)
	select {
	case terminal := <-stream.terminalSeen:
		if elapsed := time.Since(started); elapsed >= cfg.ReapDrainDelay/2 {
			t.Fatalf("remote reap used obsolete %s drain: elapsed=%s", cfg.ReapDrainDelay, elapsed)
		}
		if terminal.GetCode() != scoutv1.PortForwardTerminalErrorCode_PORT_FORWARD_TERMINAL_ERROR_CODE_SESSION_CLOSED ||
			terminal.GetMessage() != "port-forward session reaped after idle timeout" {
			t.Fatalf("terminal = %#v", terminal)
		}
	case <-time.After(time.Second):
		t.Fatal("remote reaper did not emit a wire terminal frame")
	}
	if legacyHookCalls.Load() != 0 {
		t.Fatalf("remote reap invoked legacy notifier %d times", legacyHookCalls.Load())
	}
	if _, err := sessions.Find(pfs.ID()); err == nil {
		t.Fatal("remote session remained registered after reap")
	}
	select {
	case <-handlerDone:
	case <-time.After(time.Second):
		t.Fatal("remote reaper did not return Attach handler")
	}
	base.cancel()
	attachment.waitTransport()
}

func TestManager_ReaperBlockedWriterIsBounded(t *testing.T) {
	runtime := pfconfig.Default()
	runtime.DataPlane.HandshakeTimeout = time.Second
	runtime.DataPlane.TerminalNotifyTimeout = 25 * time.Millisecond
	sessions, manager := newTestManager(t, runtime, nil, nil)
	pfs := registerRemote(t, manager, "c", "alice@example.test")
	attachment, err := manager.Claim(context.Background(), pfs.ID())
	if err != nil {
		t.Fatal(err)
	}
	stream := newBlockedPFStream(true)
	stream.recv <- clientHello()
	handlerDone := make(chan struct{})
	go func() {
		_ = attachment.Serve(stream)
		manager.ObserveAttachmentReturn(attachment)
		close(handlerDone)
	}()
	select {
	case <-stream.sendEntered:
	case <-time.After(time.Second):
		t.Fatal("writer did not enter blocked ServerHello Send")
	}

	var legacyHookCalls atomic.Int32
	sessions.SetNotifyHook(func(session.Session, string) { legacyHookCalls.Add(1) })
	time.Sleep(60 * time.Millisecond)
	startReaper(t, sessions)
	select {
	case <-handlerDone:
	case <-time.After(time.Second):
		t.Fatal("blocked writer kept Attach handler alive after bounded notification")
	}
	if legacyHookCalls.Load() != 0 {
		t.Fatalf("remote reap invoked legacy notifier %d times", legacyHookCalls.Load())
	}
	stream.cancel()
	attachment.waitTransport()
}
