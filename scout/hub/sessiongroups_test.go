// sessiongroups_test.go covers the closer of the sessions of users who lost a
// group: the rule (any lost group closes, added groups do
// not, a refusal or a gone object closes everything, nothing known closes
// nothing), each trigger — an object's event (by the owner's user name as
// given; the guard's are lower case today), a new sign-in policy, the token's
// groups with UserGroups off and an older token beside a newer one — with a
// terminal's stream told why, the tracker's bounds, a worker that never holds
// the caller, and the check after Create, exec and remote.
package hub

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	scoutv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/usergroups"
	"vortilis.com/vorpilot/internal/identity"
)

// podSessions is the pod's exec sessions and remote port-forwards: closing
// removes the matched scopes; block, when set, holds a port-forward closure.
type podSessions struct {
	mu                    sync.Mutex
	execs, portForwards   []session.SessionScope
	closedExecs, closedPF []session.SessionScope
	block                 chan struct{}
}

func scopeOf(user string, groups ...string) session.SessionScope {
	return session.SessionScope{ClusterID: "c1", Owner: session.Owner{User: user, Groups: groups}}
}

func closeMatching(scopes []session.SessionScope, match func(session.SessionScope) bool) (kept, closed []session.SessionScope) {
	for _, scope := range scopes {
		if match(scope) {
			closed = append(closed, scope)
		} else {
			kept = append(kept, scope)
		}
	}
	return kept, closed
}

func (f *podSessions) CloseExecSessionsWhere(match func(session.SessionScope) bool) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	var closed []session.SessionScope
	f.execs, closed = closeMatching(f.execs, match)
	f.closedExecs = append(f.closedExecs, closed...)
	return len(closed)
}

func (f *podSessions) CloseRemotePortForwardsWhere(match func(session.SessionScope) bool) int {
	if f.block != nil {
		<-f.block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var closed []session.SessionScope
	f.portForwards, closed = closeMatching(f.portForwards, match)
	f.closedPF = append(f.closedPF, closed...)
	return len(closed)
}

func (f *podSessions) closed() (execs, portForwards []session.SessionScope) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]session.SessionScope(nil), f.closedExecs...), append([]session.SessionScope(nil), f.closedPF...)
}

// drain runs the queued sweeps on the test's goroutine.
func drain(s *sessionGroups) {
	for _, next := range s.take() {
		s.close(next)
	}
}

func syncedUserGroups(t *testing.T, objects ...*unstructured.Unstructured) *usergroups.Source {
	t.Helper()
	source, _ := runSyncedUserGroups(t, objects...)
	return source
}

func runSyncedUserGroups(t *testing.T, objects ...*unstructured.Unstructured) (*usergroups.Source, func(name string)) {
	t.Helper()
	source, client := runUserGroupsSource(t, objects...)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go source.Run(ctx)
	if !source.WaitForSync(ctx, 5*time.Second) {
		t.Fatal("no sync")
	}
	remove := func(name string) {
		if err := client.Resource(usergroups.GVR).Namespace(visTestNamespace).Delete(ctx, name, metav1.DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, "the object goes", func() bool { return source.Object(name) == nil })
	}
	return source, remove
}

func scopeUsers(scopes []session.SessionScope) []string {
	out := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		out = append(out, fmt.Sprintf("%s%v", scope.Owner.User, scope.Owner.Groups))
	}
	return out
}

func wantClosed(t *testing.T, what string, got []session.SessionScope, want ...string) {
	t.Helper()
	users := scopeUsers(got)
	if fmt.Sprint(users) != fmt.Sprint(want) {
		t.Fatalf("closed %s = %v, want %v", what, users, want)
	}
}

func TestVerdict_AnyLostGroupCloses(t *testing.T) {
	refusal := status.Error(codes.PermissionDenied, "refused")
	cases := map[string]struct {
		verdict verdict
		opened  []string
		closes  bool
	}{
		"the same groups":            {verdict{kind: verdictGroups, groups: []string{"dev", "sre"}}, []string{"sre", "dev"}, false},
		"groups only added":          {verdict{kind: verdictGroups, groups: []string{"dev", "sre"}}, []string{"dev"}, false},
		"no groups then":             {verdict{kind: verdictGroups, groups: nil}, nil, false},
		"a group lost":               {verdict{kind: verdictGroups, groups: []string{"dev"}}, []string{"dev", "sre"}, true},
		"a group swapped for others": {verdict{kind: verdictGroups, groups: []string{"ops", "qa"}}, []string{"dev"}, true},
		"refused":                    {verdict{kind: verdictRefused, refusal: refusal}, nil, true},
		"the object gone":            {verdict{kind: verdictGone}, []string{"dev"}, true},
		"nothing known":              {verdict{kind: verdictHold}, []string{"dev"}, false},
	}
	for name, tc := range cases {
		if got := tc.verdict.closes(tc.opened); got != tc.closes {
			t.Errorf("%s: closes %t, want %t", name, got, tc.closes)
		}
	}
	if got := (verdict{kind: verdictRefused, refusal: refusal}).status(createGroupsChangedStatus); got != refusal {
		t.Fatalf("a refusal answers %v, want the guard's", got)
	}
	if got := (verdict{kind: verdictGone}).status(createGroupsChangedStatus); got != createGroupsChangedStatus {
		t.Fatalf("a gone object answers %v, want groups changed", got)
	}
}

// The owner's exact user name, capitals included, is what the object is
// asked by: a port-forward of a user whose groups did not change survives
// the object's events and a new policy.
func TestSessionGroups_AnObjectEventClosesWhatALostGroupNoLongerAllows(t *testing.T) {
	const alice = "Alice@Example.com"
	source := syncedUserGroups(t, userGroupsObject(alice, "sre", "dev"))
	sessions := &podSessions{
		execs:        []session.SessionScope{scopeOf(alice, "sre"), scopeOf(alice, "sre", "ops"), scopeOf("bob@example.com", "qa")},
		portForwards: []session.SessionScope{scopeOf(alice, "dev"), scopeOf(alice, "x")},
	}
	s := newSessionGroups(oidc.NewStreamGate(), sessions, nil, &signInGroups{source: source, policy: runPolicyStore(t, nil, true)}, quietLogger(t))

	s.objectChanged(usergroups.Name(alice), alice)
	drain(s)
	execs, portForwards := sessions.closed()
	wantClosed(t, "exec sessions", execs, alice+"[sre ops]")
	wantClosed(t, "port-forwards", portForwards, alice+"[x]")

	s.objectChanged(usergroups.Name(alice), alice) // the status written back
	s.policyChanged()
	drain(s)
	execs, portForwards = sessions.closed()
	if len(execs) != 1 || len(portForwards) != 1 {
		t.Fatalf("closed %v / %v after a status write and a policy, want nothing more", scopeUsers(execs), scopeUsers(portForwards))
	}
}

// An object gone leaves the user's groups unknown: everything closes, and the
// terminal's stream, opened with the provider's groups, is told why; the
// user's other streams are the stream check's.
func TestSessionGroups_AGoneObjectClosesEverythingAndTellsTheTerminal(t *testing.T) {
	const alice = "alice@example.com"
	source, remove := runSyncedUserGroups(t, userGroupsObject(alice, "dev"))
	gate := oidc.NewStreamGate()
	terminal := openGatedStreamOf(t, gate, execOutput, alice, "dev")
	watch := openGatedStream(t, gate, alice, "dev")
	sessions := &podSessions{execs: []session.SessionScope{scopeOf(alice, "dev")}, portForwards: []session.SessionScope{scopeOf(alice)}}
	s := newSessionGroups(gate, sessions, nil, &signInGroups{source: source}, quietLogger(t))

	remove(usergroups.Name(alice))
	s.objectChanged(usergroups.Name(alice), alice)
	drain(s)
	terminal.closedWith(t, codes.Aborted)
	if !watch.open() {
		t.Fatal("a stream other than the terminal's closed")
	}
	execs, portForwards := sessions.closed()
	wantClosed(t, "exec sessions", execs, alice+"[dev]")
	wantClosed(t, "port-forwards", portForwards, alice+"[]")
	gate.CancelAll()
}

// A policy that now refuses a user closes the user's sessions, the terminal
// with the guard's own refusal; a user it lets in keeps them, and a policy
// not loaded yet closes nothing.
func TestSessionGroups_APolicyThatRefusesTheUserClosesEverything(t *testing.T) {
	source := syncedUserGroups(t)
	policy := runPolicyStore(t, []byte(`{"schemaVersion":1,"clusters":{},"signIn":{"default":"object-required","users":{"carol@example.com":"any"}}}`), true)
	gate := oidc.NewStreamGate()
	terminal := openGatedStreamOf(t, gate, execOutput, "bob@example.com", "dev")
	sessions := &podSessions{
		execs:        []session.SessionScope{scopeOf("bob@example.com", "dev"), scopeOf("carol@example.com", "dev")},
		portForwards: []session.SessionScope{scopeOf("bob@example.com")},
	}
	s := newSessionGroups(gate, sessions, nil, &signInGroups{source: source, policy: policy}, quietLogger(t))
	s.policyChanged()
	drain(s)
	terminal.closedWith(t, codes.PermissionDenied)
	execs, portForwards := sessions.closed()
	wantClosed(t, "exec sessions", execs, "bob@example.com[dev]")
	wantClosed(t, "port-forwards", portForwards, "bob@example.com[]")

	notLoaded := &podSessions{execs: []session.SessionScope{scopeOf("bob@example.com", "dev")}}
	s = newSessionGroups(oidc.NewStreamGate(), notLoaded, nil, &signInGroups{source: source, policy: runPolicyStore(t, nil, false)}, quietLogger(t))
	s.policyChanged()
	drain(s)
	if execs, _ := notLoaded.closed(); len(execs) != 0 {
		t.Fatalf("a policy not loaded closed %v", scopeUsers(execs))
	}
}

// With UserGroups off the token's groups are the only ones: a request with a
// lost group closes the user's sessions (any case of the name), the same set
// again queues nothing, another set or an expired entry queues a sweep; the
// object's and the policy's triggers do nothing.
func TestSessionGroups_TheTokensGroupsWithUserGroupsOff(t *testing.T) {
	gate := oidc.NewStreamGate()
	terminal := openGatedStreamOf(t, gate, execOutput, "Alice@example.com", "dev", "ops")
	sessions := &podSessions{
		execs:        []session.SessionScope{scopeOf("Alice@example.com", "dev"), scopeOf("Alice@example.com", "dev", "ops"), scopeOf("bob@example.com", "ops")},
		portForwards: []session.SessionScope{scopeOf("Alice@example.com", "ops")},
	}
	s := newSessionGroups(gate, sessions, nil, nil, quietLogger(t))
	now := time.Now()
	s.now = func() time.Time { return now }

	s.objectChanged("anything", "Alice@example.com")
	s.policyChanged()
	if len(s.take()) != 0 {
		t.Fatal("an object's or a policy's trigger with UserGroups off")
	}
	s.observeToken("alice@example.com", []string{"dev"}, time.Time{})
	drain(s)
	terminal.closedWith(t, codes.Aborted)
	execs, portForwards := sessions.closed()
	wantClosed(t, "exec sessions", execs, "Alice@example.com[dev ops]")
	wantClosed(t, "port-forwards", portForwards, "Alice@example.com[ops]")

	s.observeToken("ALICE@example.com", []string{"dev", "dev"}, time.Time{})
	if queued := s.take(); len(queued) != 0 {
		t.Fatalf("the same set queued %d sweep(s)", len(queued))
	}
	s.observeToken("alice@example.com", []string{"dev", "qa"}, time.Time{})
	if queued := s.take(); len(queued) != 1 {
		t.Fatalf("another set queued %d sweep(s), want one", len(queued))
	}
	now = now.Add(tokenGroupsTTL)
	s.observeToken("alice@example.com", []string{"dev", "qa"}, time.Time{})
	if queued := s.take(); len(queued) != 1 {
		t.Fatalf("an expired entry queued %d sweep(s), want one", len(queued))
	}
}

// Two sign-ins of one user, one refreshed (newer iat) and one not: the older
// token never replaces the newest set, so groups only added close nothing;
// a session the older token opens with a group the newest set
// lacks is swept with that set, at most every staleTokenSweepEvery.
func TestSessionGroups_AnOlderTokenNeverReplacesTheNewest(t *testing.T) {
	const alice = "alice@example.com"
	older, newer := time.Now().Add(-2*time.Minute), time.Now().Add(-time.Minute)
	sessions := &podSessions{execs: []session.SessionScope{scopeOf(alice, "dev", "ops")}}
	s := newSessionGroups(oidc.NewStreamGate(), sessions, nil, nil, quietLogger(t))
	now := time.Now()
	s.now = func() time.Time { return now }

	// A group added: the refreshed sign-in first, the stale one after.
	s.observeToken(alice, []string{"dev", "ops"}, newer)
	s.observeToken(alice, []string{"dev"}, older)
	drain(s)
	if execs, _ := sessions.closed(); len(execs) != 0 {
		t.Fatalf("an older token with fewer groups closed %v", scopeUsers(execs))
	}
	if s.tokens[alice].issued != newer || !slices.Equal(s.tokens[alice].groups, []string{"dev", "ops"}) {
		t.Fatalf("the tracker holds %+v, want the newest token's", s.tokens[alice])
	}

	// A group removed: the newest set is [dev]; the stale sign-in, still
	// with ops, sweeps with [dev] — once per interval.
	newest := newer.Add(time.Minute)
	s.observeToken(alice, []string{"dev"}, newest)
	drain(s)
	sessions.execs = append(sessions.execs, scopeOf(alice, "dev", "ops")) // opened by the stale sign-in meanwhile
	s.observeToken(alice, []string{"ops", "dev"}, older)
	drain(s)
	execs, _ := sessions.closed()
	wantClosed(t, "exec sessions", execs, alice+"[dev ops]", alice+"[dev ops]")
	s.observeToken(alice, []string{"ops", "dev"}, older)
	if queued := s.take(); len(queued) != 0 {
		t.Fatalf("the stale sign-in queued %d sweep(s) again within the interval", len(queued))
	}
	now = now.Add(staleTokenSweepEvery)
	s.observeToken(alice, []string{"ops", "dev"}, older)
	if queued := s.take(); len(queued) != 1 {
		t.Fatalf("the stale sign-in queued %d sweep(s) after the interval, want one", len(queued))
	}
}

// The tracker stays bounded, and a user it dropped is swept again on the next
// request: dropping an entry loses nothing.
func TestSessionGroups_TheTrackerIsBounded(t *testing.T) {
	s := newSessionGroups(oidc.NewStreamGate(), &podSessions{}, nil, nil, nil)
	for i := 0; i <= maxTrackedTokenUsers; i++ {
		s.observeToken(fmt.Sprintf("user%d@example.com", i), []string{"dev"}, time.Time{})
	}
	if len(s.tokens) > trackedTokenUsersAfter {
		t.Fatalf("the tracker keeps %d users after an overflow, want at most %d", len(s.tokens), trackedTokenUsersAfter)
	}
	s.take()
	for i := 0; i <= maxTrackedTokenUsers; i++ {
		user := fmt.Sprintf("user%d@example.com", i)
		if _, kept := s.tokens[user]; !kept {
			s.observeToken(user, []string{"dev"}, time.Time{})
			if len(s.take()) != 1 {
				t.Fatal("a dropped user's next request queued no sweep")
			}
			return
		}
	}
	t.Fatal("no user was dropped")
}

// A user who has an object now is the object's: a token's groups seen before
// it came close nothing.
func TestSessionGroups_TheTokensGroupsSpareAUserWithAnObject(t *testing.T) {
	const alice = "alice@example.com"
	sessions := &podSessions{execs: []session.SessionScope{scopeOf(alice, "dev")}}
	s := newSessionGroups(oidc.NewStreamGate(), sessions, nil, &signInGroups{source: syncedUserGroups(t, userGroupsObject(alice, "dev"))}, nil)
	s.observeToken(alice, []string{"ops"}, time.Time{})
	drain(s)
	if execs, _ := sessions.closed(); len(execs) != 0 {
		t.Fatalf("closed %v of a user with an object", scopeUsers(execs))
	}
}

// Closing a port-forward waits for its helper: the worker does it, never the
// informer's goroutine or the request that queued it.
func TestSessionGroups_TheWorkerNeverHoldsTheCaller(t *testing.T) {
	sessions := &podSessions{portForwards: []session.SessionScope{scopeOf("alice@example.com", "ops")}, block: make(chan struct{})}
	s := newSessionGroups(oidc.NewStreamGate(), sessions, nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.Start(ctx)
	returned := make(chan struct{})
	go func() {
		s.observeToken("alice@example.com", []string{"dev"}, time.Time{})
		s.observeToken("bob@example.com", []string{"dev"}, time.Time{})
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("the request waited for the port-forward's closure")
	}
	close(sessions.block)
	waitUntil(t, "the port-forward closes", func() bool {
		_, portForwards := sessions.closed()
		return len(portForwards) == 1
	})
	s.Stop()
	s.observeToken("carol@example.com", []string{"dev"}, time.Time{})
	if len(s.take()) != 0 {
		t.Fatal("a stopped worker queued a sweep")
	}
}

// fakeExecs records what Create's check takes back.
type fakeExecs struct {
	found     string
	withdrawn *session.ExecSession
}

func (f *fakeExecs) FindExec(id string) (*session.ExecSession, error) {
	f.found = id
	return &session.ExecSession{}, nil
}

func (f *fakeExecs) WithdrawExec(exec *session.ExecSession) error {
	f.withdrawn = exec
	return nil
}

// A session created while its owner's object changed is taken back with
// "try again", a refused owner's with the refusal; a user who never had an
// object keeps the token's groups.
func TestSessionGroups_CheckCreated(t *testing.T) {
	source := syncedUserGroups(t, userGroupsObject("alice@example.com", "dev"))
	required := runPolicyStore(t, []byte(`{"schemaVersion":1,"clusters":{},"signIn":{"default":"object-required"}}`), true)
	open := newSessionGroups(oidc.NewStreamGate(), &podSessions{}, nil, &signInGroups{source: source, policy: runPolicyStore(t, nil, true)}, nil)
	strict := newSessionGroups(oidc.NewStreamGate(), &podSessions{}, nil, &signInGroups{source: source, policy: required}, nil)
	off := newSessionGroups(nil, &podSessions{}, nil, nil, nil)
	// carol's newest token, refreshed while her Create ran with an older one.
	stale, refreshed, later := time.Now().Add(-2*time.Minute), time.Now().Add(-time.Minute), time.Now()
	for _, s := range []*sessionGroups{open, off} {
		s.observeToken("carol@example.com", []string{"dev"}, refreshed)
	}
	cases := map[string]struct {
		s          *sessionGroups
		user       string
		groups     []string
		fromObject bool
		issued     time.Time
		want       codes.Code
	}{
		"the object's groups":            {open, "alice@example.com", []string{"dev"}, true, stale, codes.OK},
		"a group the object dropped":     {open, "alice@example.com", []string{"dev", "ops"}, true, stale, codes.Aborted},
		"the provider's, no object":      {open, "bob@example.com", []string{"ops"}, false, stale, codes.OK},
		"an object gone meanwhile":       {open, "bob@example.com", []string{"ops"}, true, stale, codes.Aborted},
		"refused meanwhile":              {strict, "bob@example.com", []string{"ops"}, false, stale, codes.PermissionDenied},
		"no user":                        {open, "", nil, false, stale, codes.OK},
		"UserGroups off, no newer token": {off, "bob@example.com", nil, true, stale, codes.OK},
		"a newer token lost a group":     {open, "carol@example.com", []string{"dev", "ops"}, false, stale, codes.Aborted},
		"the same, UserGroups off":       {off, "carol@example.com", []string{"dev", "ops"}, false, stale, codes.Aborted},
		"an older token, no lost group":  {off, "carol@example.com", []string{"dev"}, false, stale, codes.OK},
		"the request's token is newer":   {off, "carol@example.com", []string{"dev", "ops"}, false, later, codes.OK},
		"the request's iat is not known": {off, "carol@example.com", []string{"dev", "ops"}, false, time.Time{}, codes.OK},
		"no closer (no guard's parts)":   {nil, "alice@example.com", []string{"ops"}, true, stale, codes.OK},
	}
	for name, tc := range cases {
		if got := status.Code(tc.s.checkCreatedBy(tc.user, tc.groups, tc.fromObject, tc.issued)); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}

	// Through the link after the guard: Create's session is taken back.
	execs := &fakeExecs{}
	open.execs = execs
	parts := &authParts{}
	parts.sessionGroups.Store(open)
	ctx := identity.ContextWithIdentity(context.Background(), "alice@example.com", []string{"dev", "ops"})
	create := &grpc.UnaryServerInfo{FullMethod: scoutv1.SessionService_CreateExecSession_FullMethodName}
	created := func(context.Context, any) (any, error) { return &scoutv1.ExecSessionResponse{SessionId: "s1"}, nil }
	if _, err := parts.createdExecCheck(ctx, nil, create, created); status.Code(err) != codes.Aborted || execs.found != "s1" || execs.withdrawn == nil {
		t.Fatalf("Create: %v, found %q, withdrawn %v; want Aborted and s1 taken back", err, execs.found, execs.withdrawn != nil)
	}
	other := &grpc.UnaryServerInfo{FullMethod: watchMethod}
	if _, err := parts.createdExecCheck(ctx, nil, other, created); err != nil {
		t.Fatalf("another method: %v", err)
	}
	failed := status.Error(codes.NotFound, "no pod")
	if _, err := parts.createdExecCheck(ctx, nil, create, func(context.Context, any) (any, error) { return nil, failed }); err != failed {
		t.Fatalf("a failed Create: %v, want its own error", err)
	}
	if _, err := (&authParts{}).createdExecCheck(ctx, nil, create, created); err != nil {
		t.Fatalf("before Wire: %v", err)
	}

	// Remote Create's owner check asks the same closer, installed after it.
	if err := createdPortForwardCheck(parts)(ctx); status.Code(err) != codes.Aborted {
		t.Fatalf("remote Create: %v, want Aborted", err)
	}
	if err := createdPortForwardCheck(&authParts{})(ctx); err != nil {
		t.Fatalf("remote Create before Wire: %v", err)
	}
	if err := createdPortForwardCheck(nil)(ctx); err != nil {
		t.Fatalf("remote Create without the extension's instance: %v", err)
	}
}
