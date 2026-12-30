// interceptor_test.go tests gRPC leader-only interceptors: nil-safe bypass,
// leader pass-through, non-leader rejection with trailer, non-listed methods.
package leadership

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// mockUnaryHandler is a pass-through handler for testing.
func mockUnaryHandler(_ context.Context, _ interface{}) (interface{}, error) {
	return "ok", nil
}

// mockStreamHandler is a pass-through handler for testing.
func mockStreamHandler(_ interface{}, _ grpc.ServerStream) error {
	return nil
}

func unaryInfo(method string) *grpc.UnaryServerInfo {
	return &grpc.UnaryServerInfo{FullMethod: method}
}

func streamInfo(method string) *grpc.StreamServerInfo {
	return &grpc.StreamServerInfo{FullMethod: method}
}

// mockServerStream implements grpc.ServerStream for testing.
// Returns context.Background() from Context().
type mockServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *mockServerStream) Context() context.Context { return s.ctx }

// mockLeaseManager creates a LeaseManager with controlled isLeader state.
// Uses zero-value struct + atomic set (no K8s client needed for unit tests).
func mockLeaseManager(identity string, isLeader bool) *LeaseManager {
	lm := &LeaseManager{identity: identity}
	lm.isLeader.Store(isLeader)
	return lm
}

// --- Identity getter ---

func TestIdentity(t *testing.T) {
	lm := mockLeaseManager("pod-abc-123", true)
	if got := lm.Identity(); got != "pod-abc-123" {
		t.Errorf("Identity() = %q, want %q", got, "pod-abc-123")
	}
}

// --- No manager: a process without leader election (scout-pf) ---

func TestNilManagerPassThrough(t *testing.T) {
	interceptor := LeaderUnaryInterceptor(nil)
	methods := []string{
		"/scout.v1.ClusterService/ListClusters",
		"/scout.v1.HubAdminService/KickUser",
		"/scout.v1.SystemService/GetVersion",
		"/any.Service/AnyMethod",
	}
	for _, m := range methods {
		_, err := interceptor(context.Background(), nil, unaryInfo(m), mockUnaryHandler)
		if err != nil {
			t.Errorf("nil manager: %s should pass, got %v", m, err)
		}
	}
}

// --- Leader instance pass-through ---

func TestLeaderPassThrough(t *testing.T) {
	lm := mockLeaseManager("pod-leader", true)
	interceptor := LeaderUnaryInterceptor(lm)
	for _, m := range []string{
		"/scout.v1.ClusterService/ListClusters",
		"/scout.v1.LicenseService/Activate",
		"/scout.v1.MetaService/SyncDiagnostics",
	} {
		_, err := interceptor(context.Background(), nil, unaryInfo(m), mockUnaryHandler)
		if err != nil {
			t.Errorf("leader: %s should pass, got %v", m, err)
		}
	}
}

// --- Non-leader rejection ---

func TestNonLeaderRejected(t *testing.T) {
	lm := mockLeaseManager("pod-follower", false)
	interceptor := LeaderUnaryInterceptor(lm)

	transport := &trailerTransport{}
	ctx := grpc.NewContextWithServerTransportStream(context.Background(), transport)
	_, err := interceptor(ctx, nil, unaryInfo("/scout.v1.ClusterService/ListClusters"), mockUnaryHandler)
	if err == nil {
		t.Fatal("non-leader: ListClusters should be rejected")
	}
	st, ok := status.FromError(err)
	if !ok || st.Code() != codes.Unavailable {
		t.Errorf("expected Unavailable, got %v", err)
	}
	if st.Message() != "not leader; retry on leader instance" {
		t.Errorf("unexpected message: %q", st.Message())
	}
	// Envoy retries on another replica when it sees this trailer.
	if got := transport.trailer.Get("x-scout-leader"); !slices.Equal(got, []string{"pod-follower"}) {
		t.Errorf("trailer x-scout-leader = %v, want the refusing replica", got)
	}
}

// trailerTransport is a server transport that keeps the trailer.
type trailerTransport struct{ trailer metadata.MD }

func (*trailerTransport) Method() string               { return "" }
func (*trailerTransport) SetHeader(metadata.MD) error  { return nil }
func (*trailerTransport) SendHeader(metadata.MD) error { return nil }
func (t *trailerTransport) SetTrailer(trailer metadata.MD) error {
	t.trailer = metadata.Join(t.trailer, trailer)
	return nil
}

// A refusal is logged as a warning: the logging interceptor comes later in the
// chain and never sees it.
func TestNonLeaderRejectionIsLogged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scout.log")
	log, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelInfo, Format: "json", Output: path})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	lm := mockLeaseManager("pod-follower", false)
	lm.logger = log

	_, _ = LeaderUnaryInterceptor(lm)(context.Background(), nil, unaryInfo("/scout.v1.MetaService/SyncDiagnostics"), mockUnaryHandler)
	_ = LeaderStreamInterceptor(lm)(nil, &mockServerStream{ctx: context.Background()}, streamInfo("/scout.v1.ClusterService/WatchClusters"), mockStreamHandler)
	_, _ = LeaderUnaryInterceptor(lm)(context.Background(), nil, unaryInfo("/scout.v1.WatchService/WatchResources"), mockUnaryHandler)

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, method := range []string{"SyncDiagnostics", "WatchClusters"} {
		if !strings.Contains(text, method) {
			t.Errorf("no warning for the refused %s in %q", method, text)
		}
	}
	if strings.Contains(text, "WatchResources") {
		t.Errorf("a method any replica serves was logged as refused: %q", text)
	}
	if strings.Count(text, `"level":"warning"`) != 2 {
		t.Errorf("want two warnings, got %q", text)
	}
}

// --- Non-listed method passes on non-leader ---

func TestNonListedMethodPasses(t *testing.T) {
	lm := mockLeaseManager("pod-follower", false)
	interceptor := LeaderUnaryInterceptor(lm)
	methods := []string{
		"/scout.v1.WatchService/WatchResources",
		"/scout.v1.ObservabilityService/WatchPodLogs",
		"/scout.v1.ActionService/ExecuteBulkAction",
		"/scout.v1.AuthService/CheckCreateAccess", // any replica
		"/scout.v1.ApiService/GetResourceSchema",  // any replica
		"/unknown.Service/Unknown",
	}
	for _, m := range methods {
		_, err := interceptor(context.Background(), nil, unaryInfo(m), mockUnaryHandler)
		if err != nil {
			t.Errorf("non-listed: %s should pass on non-leader, got %v", m, err)
		}
	}
}

// --- Stream interceptor ---

func TestStreamNonLeaderRejected(t *testing.T) {
	lm := mockLeaseManager("pod-follower", false)
	interceptor := LeaderStreamInterceptor(lm)
	stream := &mockServerStream{ctx: context.Background()}
	err := interceptor(nil, stream, streamInfo("/scout.v1.ClusterService/WatchClusters"), mockStreamHandler)
	if err == nil {
		t.Fatal("stream: non-leader WatchClusters should be rejected")
	}
	st, _ := status.FromError(err)
	if st.Code() != codes.Unavailable {
		t.Errorf("expected Unavailable, got %v", st.Code())
	}
}

func TestStreamNilManagerPassThrough(t *testing.T) {
	interceptor := LeaderStreamInterceptor(nil)
	stream := &mockServerStream{ctx: context.Background()}
	err := interceptor(nil, stream, streamInfo("/scout.v1.ClusterService/WatchClusters"), mockStreamHandler)
	if err != nil {
		t.Errorf("nil manager stream should pass: %v", err)
	}
}

// --- Map completeness ---

func TestLeaderOnlyMapCount(t *testing.T) {
	if got := len(leaderOnly); got != 48 {
		t.Errorf("leaderOnly map has %d entries, want 48", got)
	}
	// The license is changed where it is validated.
	for _, method := range sescoutv1.LicenseService_ServiceDesc.Methods {
		if full := "/scout.v1.LicenseService/" + method.MethodName; !leaderOnly[full] {
			t.Errorf("license method %q must be leader-only", full)
		}
	}
	// Every visibility method needs the leader's catalog; generated names, so
	// a method added later cannot be forgotten.
	for _, method := range sescoutv1.ClusterVisibilityService_ServiceDesc.Methods {
		if full := "/scout.v1.ClusterVisibilityService/" + method.MethodName; !leaderOnly[full] {
			t.Errorf("cluster visibility method %q must be leader-only", full)
		}
	}
	// Every KubeAccessService method needs the leader's catalog or
	// its per-user lock.
	for _, method := range sescoutv1.KubeAccessService_ServiceDesc.Methods {
		if full := "/scout.v1.KubeAccessService/" + method.MethodName; !leaderOnly[full] {
			t.Errorf("kube access method %q must be leader-only", full)
		}
	}
	// The caller's session reads the leader's session registry. Generated name, so a typo
	// in the map cannot pass.
	if !leaderOnly[sescoutv1.HubSessionService_GetSession_FullMethodName] {
		t.Errorf("%s must be leader-only", sescoutv1.HubSessionService_GetSession_FullMethodName)
	}
	// The hub admin's user management acts on the leader's session
	// registry; its settings answer on any replica, and so does the sign-in
	// policy (every replica holds the policy and the
	// UserGroups cache, and writes are compare-and-swap). Checked against the
	// generated names, so a typo in the map cannot pass.
	anyReplica := map[string]bool{
		sescoutv1.HubAdminService_ListGlobalVariables_FullMethodName: true,
		sescoutv1.HubAdminService_GetUserGroupsSignIn_FullMethodName: true,
		sescoutv1.HubAdminService_SetUserGroupsSignIn_FullMethodName: true,
	}
	hubAdminPrefix := "/" + sescoutv1.HubAdminService_ServiceDesc.ServiceName + "/"
	for _, method := range sescoutv1.HubAdminService_ServiceDesc.Methods {
		full := hubAdminPrefix + method.MethodName
		want := !anyReplica[full]
		if leaderOnly[full] != want {
			t.Errorf("hub admin method %q: leader-only = %v, want %v", full, leaderOnly[full], want)
		}
	}
}

// Every listed method exists in the core's or the extension's protocols: a
// renamed one would leave the list and be served by any replica.
func TestLeaderOnlyMethodsExist(t *testing.T) {
	_ = pbv1.File_scout_v1_cluster_proto // registers the core's protocols
	for full := range leaderOnly {
		service, method, _ := strings.Cut(strings.TrimPrefix(full, "/"), "/")
		found, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName(service + "." + method))
		if err != nil {
			t.Errorf("%s: %v", full, err)
			continue
		}
		if _, ok := found.(protoreflect.MethodDescriptor); !ok {
			t.Errorf("%s is not a method", full)
		}
	}
}

// TestClusterVisibilityMethodsAreLeaderOnly: a follower refuses the visibility
// admin API with Unavailable (its catalog does not run), the leader serves it.
func TestClusterVisibilityMethodsAreLeaderOnly(t *testing.T) {
	follower := LeaderUnaryInterceptor(mockLeaseManager("pod-follower", false))
	leader := LeaderUnaryInterceptor(mockLeaseManager("pod-leader", true))
	for _, method := range []string{
		"/scout.v1.ClusterVisibilityService/GetClusterVisibility",
		"/scout.v1.ClusterVisibilityService/SetClusterVisibility",
		"/scout.v1.ClusterVisibilityService/BulkSetClusterVisibility",
		"/scout.v1.ClusterVisibilityService/SetDefaultClusterVisibility",
	} {
		if _, err := follower(context.Background(), nil, unaryInfo(method), mockUnaryHandler); status.Code(err) != codes.Unavailable {
			t.Errorf("follower %s: status = %s, want Unavailable", method, status.Code(err))
		}
		if _, err := leader(context.Background(), nil, unaryInfo(method), mockUnaryHandler); err != nil {
			t.Errorf("leader %s: %v", method, err)
		}
	}
	for _, method := range []string{
		"/scout.v1.AgentEnrollmentAdminService/CreateEnrollmentToken",
		"/scout.v1.AgentEnrollmentAdminService/CreateAgentRecoveryToken",
		"/scout.v1.AgentEnrollmentAdminService/RevokeEnrollmentToken",
		"/scout.v1.AgentEnrollmentAdminService/RevokeAgentAccess",
		"/scout.v1.AgentEnrollmentAdminService/GetAgentInstallParameters",
		"/scout.v1.AgentEnrollmentAdminService/ListEnrollmentTokens",
		"/scout.v1.AgentEnrollmentAdminService/GetAgentRegistration",
		"/scout.v1.AgentEnrollmentAdminService/RemoveAgentRegistration",
		"/scout.v1.AgentEnrollmentAdminService/SetAgentDisplayName",
	} {
		if !leaderOnly[method] {
			t.Errorf("agent enrollment admin method %q must be leader-only", method)
		}
	}
}
