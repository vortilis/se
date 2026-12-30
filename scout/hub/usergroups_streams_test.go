// usergroups_streams_test.go covers how the hub ends the streams opened with
// groups the user no longer has: the stream check compares
// what a stream was opened with to the guard's source now — other groups, an
// object gone, a user now refused (sessions too) — and spares the same groups
// from another source, an exec terminal whose groups were only added to
// (it ends, with its reason, only on a lost group) and a
// source not ready yet; the runtime wires it to the
// source and the policy, so a new object closes the user's streams, an object
// under the user's name naming someone else closes them as well, and a policy
// that now requires an object closes the streams of the users it keeps out.
package hub

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"

	scoutv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/usergroups"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
)

const (
	watchMethod = "/scout.v1.WatchService/WatchResources"
	execOutput  = scoutv1.SessionService_WatchExecOutput_FullMethodName
)

// userGroupsObject is alice's-style object for user with groups.
func userGroupsObject(user string, groups ...any) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": usergroups.APIGroup + "/" + usergroups.Version, "kind": "UserGroups",
		"metadata": map[string]any{"name": usergroups.Name(user), "namespace": visTestNamespace},
		"spec":     map[string]any{"user": user, "groups": groups},
	}}
}

// runUserGroupsSource runs a source over a fake client holding objects.
func runUserGroupsSource(t *testing.T, objects ...*unstructured.Unstructured) (*usergroups.Source, *dynamicfake.FakeDynamicClient) {
	t.Helper()
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{usergroups.GVR: "UserGroupsList"})
	for _, object := range objects {
		if _, err := client.Resource(usergroups.GVR).Namespace(visTestNamespace).Create(context.Background(), object, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	source, err := usergroups.NewSource(client, visTestNamespace)
	if err != nil {
		t.Fatal(err)
	}
	return source, client
}

func TestStreamCheck_ComparesTheStreamWithTheSourceNow(t *testing.T) {
	source, _ := runUserGroupsSource(t, userGroupsObject("alice@example.com", "sre", "dev"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go source.Run(ctx)
	if !source.WaitForSync(ctx, 5*time.Second) {
		t.Fatal("no sync")
	}
	required := runPolicyStore(t, []byte(`{"schemaVersion":1,"clusters":{},"signIn":{"default":"object-required"}}`), true)
	open := signInGroups{source: source, policy: runPolicyStore(t, nil, true)}
	stream := func(method, user string, fromObject bool, groups ...string) oidc.StreamIdentity {
		return oidc.StreamIdentity{Method: method, User: user, Groups: groups, GroupsFromObject: fromObject}
	}
	cases := map[string]struct {
		groups signInGroups
		stream oidc.StreamIdentity
		want   codes.Code // codes.OK: the stream stays
	}{
		"the object's groups, any order":   {open, stream(watchMethod, "alice@example.com", true, "dev", "sre"), codes.OK},
		"the object's groups changed":      {open, stream(watchMethod, "alice@example.com", true, "dev"), codes.Unavailable},
		"the provider's groups, the same":  {open, stream(watchMethod, "alice@example.com", false, "sre", "dev"), codes.OK},
		"the provider's groups, others":    {open, stream(watchMethod, "alice@example.com", false, "dev"), codes.Unavailable},
		"the object went away":             {open, stream(watchMethod, "bob@example.com", true, "sre"), codes.Unavailable},
		"the provider's groups, no object": {open, stream(watchMethod, "bob@example.com", false, "dev"), codes.OK},
		"now refused without an object":    {signInGroups{source: source, policy: required}, stream(watchMethod, "bob@example.com", false, "dev"), codes.PermissionDenied},
		"a policy not loaded refuses none": {signInGroups{source: source, policy: runPolicyStore(t, nil, false)}, stream(watchMethod, "bob@example.com", false, "dev"), codes.OK},
		"a terminal keeps added groups":    {open, stream(execOutput, "alice@example.com", true, "dev"), codes.OK},
		"a terminal that lost a group":     {open, stream(execOutput, "alice@example.com", true, "dev", "ops"), codes.Aborted},
		"a terminal whose object is gone":  {open, stream(execOutput, "bob@example.com", true, "sre"), codes.Aborted},
		"a provider's user's terminal":     {open, stream(execOutput, "bob@example.com", false, "dev"), codes.OK},
		"a refused user's exec ends":       {signInGroups{source: source, policy: required}, stream(execOutput, "bob@example.com", false, "dev"), codes.PermissionDenied},
	}
	for name, tc := range cases {
		if got := status.Code(tc.groups.streamCheck(tc.stream)); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

// gatedStream runs one stream through the gate's interceptor until it ends.
type gatedStream struct{ done chan error }

type ctxServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *ctxServerStream) Context() context.Context { return s.ctx }

func openGatedStream(t *testing.T, gate *oidc.StreamGate, user string, groups ...string) *gatedStream {
	t.Helper()
	return openGatedStreamOf(t, gate, watchMethod, user, groups...)
}

// openGatedStreamOf is openGatedStream for method.
func openGatedStreamOf(t *testing.T, gate *oidc.StreamGate, method, user string, groups ...string) *gatedStream {
	t.Helper()
	interceptor := oidc.StreamGateStreamInterceptor(gate, nil, func() bool { return false }, func(string) bool { return true }, nil)
	ctx := identity.ContextWithVerifiedToken(context.Background(), user, groups, time.Now(), "")
	started := make(chan struct{})
	s := &gatedStream{done: make(chan error, 1)}
	go func() {
		s.done <- interceptor(nil, &ctxServerStream{ctx: ctx}, &grpc.StreamServerInfo{FullMethod: method},
			func(_ interface{}, stream grpc.ServerStream) error {
				close(started)
				<-stream.Context().Done()
				return status.Error(codes.Canceled, "client disconnected")
			})
	}()
	select {
	case <-started:
	case err := <-s.done:
		t.Fatalf("the stream did not open: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("the stream did not open")
	}
	return s
}

func (s *gatedStream) closedWith(t *testing.T, want codes.Code) {
	t.Helper()
	select {
	case err := <-s.done:
		if status.Code(err) != want {
			t.Fatalf("closed with %v, want %v", err, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("the stream stayed open, want it closed with %v", want)
	}
}

func (s *gatedStream) open() bool {
	select {
	case err := <-s.done:
		s.done <- err
		return false
	case <-time.After(50 * time.Millisecond):
		return true
	}
}

func TestUserGroupsRuntime_ClosesTheStreamsTheSourceAndThePolicyNoLongerAllow(t *testing.T) {
	source, client := runUserGroupsSource(t)
	policy := runPolicyStore(t, nil, true)
	gate := oidc.NewStreamGate()
	r := newUserGroupsRuntime(signInGroups{source: source, policy: policy}, 5*time.Second, gate, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.Start(ctx)
	defer r.Stop()

	alice := openGatedStream(t, gate, "alice@example.com", "dev")
	bob := openGatedStream(t, gate, "bob@example.com", "dev")
	carol := openGatedStream(t, gate, "carol@example.com", "dev")

	// The reconciler writes alice's groups: her stream reconnects, the others stay.
	if _, err := client.Resource(usergroups.GVR).Namespace(visTestNamespace).Create(ctx, userGroupsObject("alice@example.com", "sre"), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	alice.closedWith(t, codes.Unavailable)
	if !bob.open() || !carol.open() {
		t.Fatal("another user's stream closed")
	}

	// The sign-in policy now requires an object, except for carol.
	signIn := visibility.SignInPolicy{Default: visibility.SignInObjectRequired, Users: map[string]visibility.SignInMode{"carol@example.com": visibility.SignInAny}}
	if _, err := policy.SetSignIn(ctx, signIn, policy.Snapshot().Revision()); err != nil {
		t.Fatal(err)
	}
	bob.closedWith(t, codes.PermissionDenied)
	if !carol.open() {
		t.Fatal("a user the policy lets in lost the stream")
	}
	gate.CancelAll()
	carol.closedWith(t, codes.Canceled)
}

// An object under alice's name that names someone else (a stray space in
// spec.user) refuses alice: her open streams end too.
func TestUserGroupsRuntime_AnObjectUnderTheUsersNameClosesTheUsersStreams(t *testing.T) {
	source, client := runUserGroupsSource(t)
	gate := oidc.NewStreamGate()
	r := newUserGroupsRuntime(signInGroups{source: source}, 5*time.Second, gate, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.Start(ctx)
	defer r.Stop()

	alice := openGatedStream(t, gate, "alice@example.com", "dev")
	stray := userGroupsObject("alice@example.com ", "sre")
	stray.SetName(usergroups.Name("alice@example.com"))
	if _, err := client.Resource(usergroups.GVR).Namespace(visTestNamespace).Create(ctx, stray, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	alice.closedWith(t, codes.PermissionDenied)
}
