// access_test.go covers blocks and freed seats across the processes of a hub,
// over one policy Secret: replicas built from the real
// Store, dispatcher, stream gate and session registry, the leader's
// HubAdminService writing. A block closes streams, terminals and port-forwards
// on every replica, whoever wrote it, and only the leader tells the
// port-forward authority; an administrator whose own seat was freed is closed
// once; a restart and a change of the leader keep it all; and a process neither
// serves nor campaigns before it read the policy.
package hub

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"

	scoutv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/core/session"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/leaderconfig"
	"vortilis.com/vorpilot/internal/enterprise/leadership"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
	"vortilis.com/vorpilot/internal/enterprise/rpc"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
)

const (
	accessAlice = "alice@example.com"
	accessBob   = "bob@example.com"
	accessRoot  = "root@example.com" // visAdminCtx
	accessOther = "other-root@example.com"
)

// newPolicyAPI is a fake API server that stamps the resourceVersion of every
// written Secret and refuses a stale update, as the Store expects.
func newPolicyAPI(objects ...k8sruntime.Object) *k8sfake.Clientset {
	return stampSecrets(k8sfake.NewClientset(objects...))
}

func stampSecrets(clientset *k8sfake.Clientset) *k8sfake.Clientset {
	secrets := corev1.SchemeGroupVersion.WithResource("secrets")
	stamp := func(secret *corev1.Secret) *corev1.Secret {
		secret = secret.DeepCopy()
		secret.ResourceVersion = strconv.FormatUint(visTestRevision.Add(1), 10)
		return secret
	}
	clientset.PrependReactor("create", "secrets", func(action k8stesting.Action) (bool, k8sruntime.Object, error) {
		secret := stamp(action.(k8stesting.CreateAction).GetObject().(*corev1.Secret))
		return true, secret, clientset.Tracker().Create(secrets, secret, action.GetNamespace())
	})
	clientset.PrependReactor("update", "secrets", func(action k8stesting.Action) (bool, k8sruntime.Object, error) {
		given := action.(k8stesting.UpdateAction).GetObject().(*corev1.Secret)
		stored, err := clientset.Tracker().Get(secrets, action.GetNamespace(), given.Name)
		if err != nil {
			return true, nil, err
		}
		if stored.(*corev1.Secret).ResourceVersion != given.ResourceVersion {
			return true, nil, apierrors.NewConflict(secrets.GroupResource(), given.Name, nil)
		}
		secret := stamp(given)
		return true, secret, clientset.Tracker().Update(secrets, secret, action.GetNamespace())
	})
	return clientset
}

// accessReplica is one process of the hub as far as access goes.
type accessReplica struct {
	store    *visibility.Store
	registry *oidc.SessionRegistry
	gate     *oidc.StreamGate
	sessions *fakeSessions
	enforcer *accessEnforcer
	admin    *rpc.HubAdminService
	leads    atomic.Bool

	mu   sync.Mutex
	told []string // what the port-forward authority heard
}

func newAccessReplica(t *testing.T, api *k8sfake.Clientset, leads bool) *accessReplica {
	t.Helper()
	cfg, log := visOIDCConfig(), quietLogger(t)
	store, err := visibility.NewStore(api, visTestNamespace, visStoreOptions())
	if err != nil {
		t.Fatal(err)
	}
	r := &accessReplica{store: store, sessions: &fakeSessions{log: &callLog{}}}
	r.leads.Store(leads)
	r.registry, r.gate = newSessionRegistry(cfg, log)
	t.Cleanup(r.registry.Stop)
	r.registry.SetAccessSource(store)
	r.registry.OnBlockChange(func(owner string, blocked bool) { r.hear(fmt.Sprint(owner, " blocked=", blocked)) })
	r.registry.OnSeatRelease(func(owner string) { r.hear(owner + " freed") })
	r.registry.OnOwnerRevoke(func(owner string) { r.hear(owner + " revoked: the fence would cut everybody") })
	r.enforcer = &accessEnforcer{
		source: store, ledger: r.registry, streams: r.gate, sessions: r.sessions,
		isAdmin: cfg.IsAdminGroups, leads: r.leads.Load, log: log, now: time.Now,
	}
	r.admin = rpc.NewHubAdminService(cfg, nil, log)
	r.admin.SetSeats(r.registry.SeatRule(func() int { return 0 }))
	r.admin.SetAccess(store, r.enforcer.apply)
	runtime := newClusterVisibilityRuntime(store, newVisibilityDispatcher(dispatcherParts{source: store, access: r.enforcer}, cfg.IsAdminGroups))
	runtime.Start(context.Background())
	t.Cleanup(runtime.Stop)
	waitUntil(t, "the replica reads the policy", func() bool { return store.Snapshot().Loaded() })
	return r
}

func (r *accessReplica) hear(what string) {
	r.mu.Lock()
	r.told = append(r.told, what)
	r.mu.Unlock()
}

// heard is what the authority heard, each thing once: the RPC and the
// dispatcher may both tell it.
func (r *accessReplica) heard() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Compact(slices.Clone(r.told))
}

// serve gives the replica sessions of user and returns their open streams.
func (r *accessReplica) serve(t *testing.T, user string, groups ...string) (watch, terminal *gatedStream) {
	t.Helper()
	owner := session.Owner{User: user, Groups: groups}
	r.sessions.mu.Lock()
	r.sessions.execs = append(r.sessions.execs, session.SessionScope{ClusterID: "prod", Owner: owner})
	r.sessions.portForwards = append(r.sessions.portForwards, session.SessionScope{ClusterID: "prod", Owner: owner})
	r.sessions.mu.Unlock()
	return openGatedStream(t, r.gate, user, groups...),
		openGatedStreamOf(t, r.gate, scoutv1.SessionService_WatchExecOutput_FullMethodName, user, groups...)
}

// open lists whose exec sessions and port-forwards are left.
func (r *accessReplica) open() (execs, portForwards string) {
	r.sessions.mu.Lock()
	defer r.sessions.mu.Unlock()
	users := func(scopes []session.SessionScope) string {
		var out []string
		for _, scope := range scopes {
			out = append(out, scope.Owner.User)
		}
		return strings.Join(out, ",")
	}
	return users(r.sessions.execs), users(r.sessions.portForwards)
}

func (r *accessReplica) refusal(user string, groups ...string) codes.Code {
	return status.Code(r.registry.AccessRefusal(identityCtx(user, groups...)))
}

func TestAccess_ABlockActsOnEveryReplicaAndEndsWithTheUnblock(t *testing.T) {
	api := newPolicyAPI()
	leader, follower := newAccessReplica(t, api, true), newAccessReplica(t, api, false)
	replicas := map[string]*accessReplica{"the leader": leader, "the other replica": follower}
	streams := map[string][2]*gatedStream{}
	bobs := map[string]*gatedStream{}
	for name, replica := range replicas {
		watch, terminal := replica.serve(t, "Alice@example.com", "dev") // as the provider spells it
		streams[name] = [2]*gatedStream{watch, terminal}
		bobs[name], _ = replica.serve(t, accessBob, "dev")
	}

	if _, err := leader.admin.KickUser(visAdminCtx(), &sescoutv1.KickUserRequest{Email: " ALICE@example.com"}); err != nil {
		t.Fatal(err)
	}
	// Where the administrator's call was served access is closed with the answer.
	if execs, portForwards := leader.open(); execs != accessBob || portForwards != accessBob {
		t.Errorf("open on the leader: execs %s, port-forwards %s; want bob's", execs, portForwards)
	}
	for name, replica := range replicas {
		streams[name][0].closedWith(t, codes.PermissionDenied)
		streams[name][1].closedWith(t, codes.PermissionDenied) // the terminal says why
		waitUntil(t, name+" closes alice's sessions", func() bool {
			execs, portForwards := replica.open()
			return execs == accessBob && portForwards == accessBob
		})
		if got := replica.refusal("alice@Example.com"); got != codes.PermissionDenied {
			t.Errorf("a new call on %s: %v", name, got)
		}
		if !bobs[name].open() {
			t.Errorf("bob's stream on %s was closed", name)
		}
	}

	if _, err := leader.admin.UnblockUser(visAdminCtx(), &sescoutv1.UnblockUserRequest{Email: accessAlice}); err != nil {
		t.Fatal(err)
	}
	for name, replica := range replicas {
		waitUntil(t, name+" lets alice in", func() bool { return replica.refusal(accessAlice) == codes.OK })
	}
	waitUntil(t, "the authority hears both", func() bool {
		return slices.Equal(leader.heard(), []string{accessAlice + " blocked=true", accessAlice + " blocked=false"})
	})
	if got := follower.heard(); len(got) != 0 {
		t.Errorf("a replica that does not lead told the authority %v", got)
	}
}

func TestAccess_AFreedSeatActsOnEveryReplica(t *testing.T) {
	api := newPolicyAPI()
	leader, follower := newAccessReplica(t, api, true), newAccessReplica(t, api, false)
	onLeader, _ := leader.serve(t, accessAlice, "dev")
	onFollower, terminal := follower.serve(t, accessAlice, "dev")
	if _, err := leader.admin.ReleaseSeat(visAdminCtx(), &sescoutv1.ReleaseSeatRequest{Email: accessAlice}); err != nil {
		t.Fatal(err)
	}
	for _, stream := range []*gatedStream{onLeader, onFollower, terminal} {
		stream.closedWith(t, codes.ResourceExhausted)
	}
	for _, replica := range []*accessReplica{leader, follower} {
		waitUntil(t, "her sessions close", func() bool { execs, portForwards := replica.open(); return execs+portForwards == "" })
		if got := replica.refusal(accessAlice); got != codes.ResourceExhausted {
			t.Errorf("a new call: %v", got)
		}
	}
	if got := leader.heard(); !slices.Equal(got, []string{accessAlice + " freed"}) || len(follower.heard()) != 0 {
		t.Errorf("the authority heard %v from the leader and %v from the other", got, follower.heard())
	}
}

func TestAccess_AnAdministratorWhoseSeatWasFreedIsClosedOnce(t *testing.T) {
	api := newPolicyAPI()
	leader, follower := newAccessReplica(t, api, true), newAccessReplica(t, api, false)
	release := func() {
		t.Helper()
		if _, err := leader.admin.ReleaseSeat(visAdminCtx(), &sescoutv1.ReleaseSeatRequest{Email: accessOther}); err != nil {
			t.Fatal(err)
		}
	}
	watch, terminal := follower.serve(t, accessOther, visTestAdminGroup)
	release()
	watch.closedWith(t, codes.Unavailable) // reconnects
	terminal.closedWith(t, codes.Aborted)  // cannot
	waitUntil(t, "the sessions close", func() bool { execs, portForwards := follower.open(); return execs+portForwards == "" })
	if got := follower.refusal(accessOther, visTestAdminGroup); got != codes.OK {
		t.Fatalf("an administrator manages without a seat, got %v", got)
	}

	// What they open now stays, whatever else changes in the document.
	again, _ := follower.serve(t, accessOther, visTestAdminGroup)
	if err := leader.store.Block(t.Context(), accessAlice, accessRoot, time.Now()); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the other change arrives", func() bool { return follower.refusal(accessAlice) == codes.PermissionDenied })
	if !again.open() {
		t.Error("another change of the document closed it again")
	}
	if execs, _ := follower.open(); execs != accessOther {
		t.Errorf("exec sessions = %q", execs)
	}

	time.Sleep(1100 * time.Millisecond) // the record keeps whole seconds
	release()                           // freed once more: a new hold
	again.closedWith(t, codes.Unavailable)
}

func TestAccess_ABlockWrittenByHandActsToo(t *testing.T) {
	secret := visSecret(t)
	api := newPolicyAPI(secret)
	replica := newAccessReplica(t, api, true)
	stream, _ := replica.serve(t, accessAlice, visTestAdminGroup)
	edited := secret.DeepCopy()
	edited.Data[visibility.DataKey] = []byte(`{"schemaVersion":1,"clusters":{},"access":{"blocked":{" Alice@Example.com":{}}}}`)
	if _, err := api.CoreV1().Secrets(visTestNamespace).Update(t.Context(), edited, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	stream.closedWith(t, codes.PermissionDenied) // an administrator too
	waitUntil(t, "her sessions close", func() bool { execs, portForwards := replica.open(); return execs+portForwards == "" })
	if got := replica.heard(); !slices.Equal(got, []string{accessAlice + " blocked=true"}) {
		t.Errorf("the authority heard %v", got)
	}
}

func TestAccess_ABlockRepeatedClosesAnewAndTheDocumentDecides(t *testing.T) {
	replica := newAccessReplica(t, newPolicyAPI(), true)
	kick := func() {
		t.Helper()
		if _, err := replica.admin.KickUser(visAdminCtx(), &sescoutv1.KickUserRequest{Email: accessAlice}); err != nil {
			t.Fatal(err)
		}
	}
	kick()
	left, _ := replica.serve(t, accessAlice, "dev") // as if something had slipped in
	kick()
	left.closedWith(t, codes.PermissionDenied)
	if execs, portForwards := replica.open(); execs+portForwards != "" {
		t.Errorf("left open: %s, %s", execs, portForwards)
	}

	// A block and an unblock that cross: whoever closes last closes by the
	// document, which says she is free.
	if err := replica.store.Unblock(t.Context(), accessAlice, accessRoot); err != nil {
		t.Fatal(err)
	}
	stream, _ := replica.serve(t, accessAlice, "dev")
	replica.enforcer.apply(accessAlice)
	if !stream.open() {
		t.Error("closed for a request the document no longer agrees with")
	}
}

func TestAccess_ARestartAndANewLeaderKeepTheBlock(t *testing.T) {
	api := newPolicyAPI()
	old, next := newAccessReplica(t, api, true), newAccessReplica(t, api, false)
	if _, err := old.admin.KickUser(visAdminCtx(), &sescoutv1.KickUserRequest{Email: accessAlice}); err != nil {
		t.Fatal(err)
	}
	// It refuses as soon as it reads the policy, and its round comes after that: a replica
	// that began to lead in between would tell the authority of the block once more.
	waitUntil(t, "the next leader's round has seen it", func() bool {
		next.enforcer.mu.Lock()
		defer next.enforcer.mu.Unlock()
		return next.enforcer.blocked[accessAlice] && next.refusal(accessAlice) == codes.PermissionDenied
	})
	old.leads.Store(false)
	next.leads.Store(true)
	restarted := newAccessReplica(t, api, false)
	if got := restarted.refusal(accessAlice); got != codes.PermissionDenied {
		t.Errorf("after a restart: %v", got)
	}
	list, err := next.admin.ListBlockedUsers(visAdminCtx(), &sescoutv1.ListBlockedUsersRequest{})
	if err != nil || len(list.GetUsers()) != 1 || list.GetUsers()[0].GetBlockedBy() != accessRoot || list.GetUsers()[0].GetBlockedAtUnix() == 0 {
		t.Fatalf("the new leader lists %v, %v", list.GetUsers(), err)
	}
	if _, err := next.admin.UnblockUser(visAdminCtx(), &sescoutv1.UnblockUserRequest{Email: accessAlice}); err != nil {
		t.Fatal(err)
	}
	if got := next.heard(); !slices.Equal(got, []string{accessAlice + " blocked=false"}) {
		t.Errorf("the new leader told the authority %v", got)
	}
}

func TestAccess_AWriteThatFailsClosesNothing(t *testing.T) {
	api := newPolicyAPI()
	replica := newAccessReplica(t, api, true)
	stream, _ := replica.serve(t, accessAlice, "dev")
	api.PrependReactor("create", "secrets", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
		return true, nil, errors.New("the API server is away")
	})
	_, kick := replica.admin.KickUser(visAdminCtx(), &sescoutv1.KickUserRequest{Email: accessAlice})
	_, free := replica.admin.ReleaseSeat(visAdminCtx(), &sescoutv1.ReleaseSeatRequest{Email: accessAlice})
	if status.Code(kick) != codes.Unavailable || status.Code(free) != codes.Unavailable {
		t.Errorf("KickUser = %v, ReleaseSeat = %v", kick, free)
	}
	if !stream.open() || replica.refusal(accessAlice) != codes.OK || len(replica.heard()) != 0 {
		t.Error("access was closed without a record")
	}
}

func TestAccess_WhatAKeptOutUserJustCreatedIsTakenBack(t *testing.T) {
	replica := newAccessReplica(t, newPolicyAPI(), true)
	execs := &fakeExecs{}
	parts := &authParts{sessions: replica.registry}
	parts.sessionGroups.Store(newSessionGroups(replica.gate, replica.sessions, execs, nil, nil))
	ctx := identityCtx(accessAlice, "dev")
	create := &grpc.UnaryServerInfo{FullMethod: scoutv1.SessionService_CreateExecSession_FullMethodName}
	_, err := parts.createdExecCheck(ctx, nil, create, func(context.Context, any) (any, error) {
		// Blocked while the session was being created: the closer ran before it registered.
		return &scoutv1.ExecSessionResponse{SessionId: "s1"}, replica.store.Block(t.Context(), accessAlice, accessRoot, time.Now())
	})
	if status.Code(err) != codes.PermissionDenied || execs.found != "s1" || execs.withdrawn == nil {
		t.Errorf("Create = %v, found %q; want the session taken back", err, execs.found)
	}
	if err := createdPortForwardCheck(parts)(ctx); status.Code(err) != codes.PermissionDenied {
		t.Errorf("remote Create = %v", err)
	}
}

// The hub's own wiring joins the parts the tests above build by hand: on main
// Scout the admin's service writes and closes, and there and on scout-pf the
// runtime's dispatcher closes what the document blocks.
func TestWireClusterVisibility_BlocksReachTheProcess(t *testing.T) {
	for _, role := range []config.ProcessRole{config.ProcessRoleDefault, pfconfig.Role} {
		t.Run(string(role), func(t *testing.T) {
			f := newVisWiringFixture(t, role, true)
			stampSecrets(f.clientset)
			registry, gate := newSessionRegistry(f.wiring.OIDC, quietLogger(t))
			defer registry.Stop()
			registry.SetAccessSource(f.store)
			f.wiring.UserSessions, f.wiring.StreamGate = registry, gate
			told := make(chan string, 8)
			registry.OnBlockChange(func(owner string, _ bool) { told <- owner })
			if role == config.ProcessRoleDefault {
				f.wiring.HubAdmin = rpc.NewHubAdminService(f.wiring.OIDC, nil, quietLogger(t))
				f.wiring.LeaseManager = leadingLeases(t)
			}
			portForwards, err := remotepf.New(f.wiring.Sessions, "scout", *pfconfig.Default(), nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			f.wiring.RemotePortForwards = portForwards
			runtime, err := wireClusterVisibility(f.wiring, f.store)
			if err != nil {
				t.Fatal(err)
			}
			open := map[string]string{}
			for _, user := range []string{accessAlice, "carol@example.com"} {
				pfs, err := session.NewPortForwardSession(context.Background(), &session.PortForwardConfig{
					ClusterName: "prod", Namespace: "default", PodName: "pod", PodPort: 80, Mode: session.ModeRemote,
					Clientset: k8sfake.NewClientset(), RestConfig: &rest.Config{Host: "https://kubernetes.invalid"},
				})
				if err != nil {
					t.Fatal(err)
				}
				if err := portForwards.RegisterAdmitted(context.Background(), pfs, remotepf.Registration{NormalizedOwner: user, OwnerGroups: []string{"dev"}}); err != nil {
					t.Fatal(err)
				}
				open[user] = pfs.ID()
			}
			runtime.Start(context.Background())
			defer runtime.Stop()
			runtime.WaitFirstRead(context.Background(), visTestWait, nil)

			stream := openGatedStream(t, gate, accessAlice, "dev")
			if f.wiring.HubAdmin != nil {
				if _, err := f.wiring.HubAdmin.KickUser(visAdminCtx(), &sescoutv1.KickUserRequest{Email: accessAlice}); err != nil {
					t.Fatal(err)
				}
			} else if err := f.store.Block(t.Context(), accessAlice, accessRoot, time.Now()); err != nil {
				t.Fatal(err)
			}
			stream.closedWith(t, codes.PermissionDenied)
			waitUntil(t, "the blocked user's port forward is closed", func() bool { return !portForwards.IsRemote(open[accessAlice]) })
			if !portForwards.IsRemote(open["carol@example.com"]) {
				t.Error("another user's port forward was closed with it")
			}
			// The leader's port-forward authority hears of it; scout-pf has none.
			if role != config.ProcessRoleDefault {
				return
			}
			select {
			case owner := <-told:
				if owner != accessAlice {
					t.Errorf("the authority heard of %s", owner)
				}
			case <-time.After(visTestWait):
				t.Error("the leader's authority did not hear of the block")
			}
		})
	}
}

// fastTimings elect a leader quickly.
func fastTimings() leaderconfig.Config {
	timings := *leaderconfig.Default()
	timings.LeaseDuration, timings.RenewDeadline, timings.RetryPeriod = 2*time.Second, time.Second, 50*time.Millisecond
	return timings
}

// leadingLeases is a leader election this process has won.
func leadingLeases(t *testing.T) *leadership.LeaseManager {
	t.Helper()
	leases := newLeaseManager(fastTimings(), k8sfake.NewSimpleClientset(), "vorp", quietLogger(t))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); leases.Start(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	waitUntil(t, "the replica leads", leases.IsLeader)
	return leases
}

// The instance hands Wire the guard's own registry: its methods are nil-safe,
// so without it nobody would notice that the seats and the authority hear
// nothing.
func TestInstance_TheWiringCarriesTheGuardsRegistry(t *testing.T) {
	prepared, err := prepare(prepareDeps(t, enrollmentConfig(), visOIDCConfig(), k8sfake.NewClientset()))
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Release()
	in := instanceOf(prepared)
	if full := in.fullWiring(app.Wiring{Config: in.cfg}); full.UserSessions == nil || full.UserSessions != in.auth.sessions {
		t.Fatalf("UserSessions = %p, want the guard's %p", full.UserSessions, in.auth.sessions)
	}
}

// The runtime opens nothing and campaigns for nothing before it knows who is
// blocked; past the limit it serves, and still does not campaign.
func TestHubRuntime_StartWaitsForThePolicyAndElectsAfterIt(t *testing.T) {
	before := policyReadWait
	policyReadWait = 200 * time.Millisecond
	defer func() { policyReadWait = before }()

	api := newPolicyAPI(visSecret(t))
	release := make(chan struct{})
	api.PrependReactor("get", "secrets", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
		<-release
		return false, nil, nil
	})
	store, err := visibility.NewStore(api, visTestNamespace, visStoreOptions())
	if err != nil {
		t.Fatal(err)
	}
	parts, err := buildAuthParts(inClusterDeps(app.PrepareDeps{
		Config: enrollmentConfig(), Authenticate: true, Log: quietLogger(t),
	}, k8sfake.NewSimpleClientset(), "vorp"), oidcSettings{guard: visOIDCConfig()}, fastTimings())
	if err != nil {
		t.Fatal(err)
	}
	runtime := &hubRuntime{auth: parts, visibility: newClusterVisibilityRuntime(store, newVisibilityDispatcher(dispatcherParts{source: store}, nil))}
	ctx, cancel := context.WithCancel(context.Background())
	answer := sync.OnceFunc(func() { close(release) })
	defer func() {
		answer() // the Store waits in the read: a failed test must end too
		cancel()
		runtime.Stop()
	}()

	started := time.Now()
	runtime.Start(ctx)
	if waited := time.Since(started); waited < policyReadWait || store.Snapshot().Loaded() {
		t.Fatalf("opened the port after %s without the policy", waited)
	}
	time.Sleep(300 * time.Millisecond) // six tries of an election
	if parts.leases.IsLeader() {
		t.Fatal("leads without knowing who is blocked")
	}
	answer()
	waitUntil(t, "it leads once the policy is read", parts.leases.IsLeader)
}

func TestAccessEnforcer_NilAndNotLoadedDoNothing(t *testing.T) {
	var none *accessEnforcer
	none.apply(accessAlice)
	(&accessEnforcer{source: newFakePolicySource(notLoadedSnapshot(t))}).apply(accessAlice)
}

func TestWaitFirstRead_ServesOnlyOnceThePolicyIsReadOrTheLimitPassed(t *testing.T) {
	api := newPolicyAPI(visSecret(t))
	release := make(chan struct{})
	api.PrependReactor("get", "secrets", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
		<-release
		return false, nil, nil
	})
	store, err := visibility.NewStore(api, visTestNamespace, visStoreOptions())
	if err != nil {
		t.Fatal(err)
	}
	runtime := newClusterVisibilityRuntime(store, newVisibilityDispatcher(dispatcherParts{source: store}, nil))
	runtime.Start(context.Background())
	defer runtime.Stop()

	started := time.Now()
	runtime.WaitFirstRead(context.Background(), 30*time.Millisecond, quietLogger(t))
	if waited := time.Since(started); waited < 30*time.Millisecond || store.Snapshot().Loaded() {
		t.Errorf("waited %s for a policy that is not read", waited)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	runtime.WaitFirstRead(cancelled, time.Hour, nil)

	time.AfterFunc(20*time.Millisecond, func() { close(release) })
	runtime.WaitFirstRead(context.Background(), visTestWait, nil)
	if !store.Snapshot().Loaded() {
		t.Error("returned before the first read")
	}
	var none *clusterVisibilityRuntime
	none.WaitFirstRead(context.Background(), time.Hour, nil)
}

func TestAuthParts_CampaignsOnlyOnceThePolicyIsRead(t *testing.T) {
	timings := fastTimings()
	parts, err := buildAuthParts(inClusterDeps(app.PrepareDeps{
		Config: enrollmentConfig(), Authenticate: true, Log: quietLogger(t),
	}, k8sfake.NewSimpleClientset(), "vorp"), oidcSettings{guard: visOIDCConfig()}, timings)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		parts.release()
	}()
	read := make(chan struct{})
	parts.startLeadership(ctx, read)
	time.Sleep(6 * timings.RetryPeriod)
	if parts.leases.IsLeader() {
		t.Fatal("leads without knowing who is blocked")
	}
	close(read)
	deadline := time.Now().Add(10 * time.Second)
	for !parts.leases.IsLeader() {
		if time.Now().After(deadline) {
			t.Fatal("never campaigned after the first read")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestAuthParts_StopsWhileItWaitsForThePolicy(t *testing.T) {
	parts, err := buildAuthParts(inClusterDeps(app.PrepareDeps{
		Config: enrollmentConfig(), Authenticate: true, Log: quietLogger(t),
	}, k8sfake.NewSimpleClientset(), "vorp"), oidcSettings{guard: visOIDCConfig()}, *leaderconfig.Default())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	parts.startLeadership(ctx, make(chan struct{}))
	parts.stepDown()
	cancel()
	stopped := make(chan struct{})
	go func() { defer close(stopped); parts.release() }()
	select {
	case <-stopped:
	case <-time.After(visTestWait):
		t.Fatal("the shutdown waits for a policy that never comes")
	}
}
