// interceptor_test.go tests gRPC license interceptors: always-allowed methods,
// blocked methods without license, pass-through for nil manager, and stream interceptor.
//
// Tests construct the resolver via the wrapManager(mgr) helper.
//
// The deployment-level block is the one rule. A hub without a license is not under it:
// only a standalone process built without licensing is.
package licensing

import (
	"context"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/rpcpolicy"
)

// mockUnaryHandler is a simple pass-through handler for testing.
func mockUnaryHandler(_ context.Context, _ interface{}) (interface{}, error) {
	return "ok", nil
}

// mockStreamHandler is a simple pass-through handler for testing.
func mockStreamHandler(_ interface{}, _ grpc.ServerStream) error {
	return nil
}

func unaryInfo(method string) *grpc.UnaryServerInfo {
	return &grpc.UnaryServerInfo{FullMethod: method}
}

func streamInfo(method string) *grpc.StreamServerInfo {
	return &grpc.StreamServerInfo{FullMethod: method}
}

func activeLicenseManager(t *testing.T) *LicenseManager {
	t.Helper()
	// newTestManager wires a mock provider → active server-std license, standalone
	// mode.
	mgr := newTestManager(t)
	if err := mgr.Load(); err != nil {
		t.Fatal(err)
	}
	return mgr
}

// noLicenseManager is the manager of a hub without a license.
func noLicenseManager(t *testing.T) *LicenseManager {
	t.Helper()
	mgr := NewLicenseManager("/nonexistent/path", ModeStandalone, EncryptionConfig{}, nil)
	_ = mgr.Load()
	return mgr
}

// wrapManager constructs a Resolver from a single LicenseManager.
// Mode is read from mgr.Mode() so the resolver's mode-dependent rules (deployment
// block, port-forward) match the manager's mode.
func wrapManager(mgr *LicenseManager) *Resolver {
	if mgr == nil {
		return nil
	}
	return NewResolver(mgr, mgr.Mode(), nil)
}

// --- Unary interceptor tests ---

// A hub without a license serves these like everything else. Activate and Deactivate are no
// exception from the check (rpcpolicy leaves them out on purpose): they pass because the hub
// works.
func TestInterceptor_WithoutALicenseTheLicenseCanBeManaged(t *testing.T) {
	mgr := noLicenseManager(t) // no license
	interceptor := LicenseUnaryInterceptor(wrapManager(mgr), nil)

	for _, method := range []string{
		"/scout.v1.MetaService/SyncDiagnostics",
		"/scout.v1.SystemService/GetVersion",
		"/scout.v1.SystemService/GetConfig",
		"/scout.v1.LicenseService/Activate",
		"/scout.v1.LicenseService/Deactivate",
		"/scout.v1.LicenseService/GetStatus",
	} {
		_, err := interceptor(context.Background(), nil, unaryInfo(method), mockUnaryHandler)
		if err != nil {
			t.Errorf("%s blocked on a hub without a license: %v", method, err)
		}
	}
}

// featureMethods are features every hub has, with a license or without: permission
// reports, topology, file transfer and Job retrigger.
var featureMethods = []string{
	"/scout.v1.AuthService/GetAllPermissions",
	"/scout.v1.AuthService/GetPermissionsSummary",
	"/scout.v1.DiscoveryService/GetTopology",
	"/scout.v1.ActionService/DownloadFile",
	"/scout.v1.ActionService/UploadFileChunk",
	"/scout.v1.ActionService/ExecuteJobAction",
}

func TestInterceptor_EveryFeatureWithoutLicense(t *testing.T) {
	for _, m := range featureMethods {
		expectAllowed(t, noLicenseManager(t), m)
	}
}

// TestInterceptorCheckCreateAccessNeedsNoLicense: the create check and the
// schema of the create form work without a license.
func TestInterceptorCheckCreateAccessNeedsNoLicense(t *testing.T) {
	interceptor := LicenseUnaryInterceptor(wrapManager(noLicenseManager(t)), nil)
	for _, method := range []string{
		"/scout.v1.AuthService/CheckCreateAccess",
		"/scout.v1.ApiService/GetResourceSchema", // the schema of the form
	} {
		if _, err := interceptor(context.Background(), nil, unaryInfo(method), mockUnaryHandler); err != nil {
			t.Errorf("%s must pass without a license: %v", method, err)
		}
	}
}

func TestInterceptorAllowedWithLicense(t *testing.T) {
	mgr := activeLicenseManager(t)
	interceptor := LicenseUnaryInterceptor(wrapManager(mgr), nil)

	_, err := interceptor(context.Background(), nil, unaryInfo("/scout.v1.AuthService/GetAllPermissions"), mockUnaryHandler)
	if err != nil {
		t.Errorf("GetAllPermissions should pass with active license: %v", err)
	}
}

func TestInterceptorNilManager(t *testing.T) {
	interceptor := LicenseUnaryInterceptor(nil, nil)

	// All methods should pass through
	methods := []string{
		"/scout.v1.AuthService/GetAllPermissions",
		"/scout.v1.AuthService/GetPermissionsSummary",
		"/scout.v1.WatchService/WatchResources",
		"/scout.v1.MetaService/SyncDiagnostics",
	}

	for _, method := range methods {
		_, err := interceptor(context.Background(), nil, unaryInfo(method), mockUnaryHandler)
		if err != nil {
			t.Errorf("nil manager: %s should pass through, got: %v", method, err)
		}
	}
}

func TestInterceptorPassThrough(t *testing.T) {
	mgr := noLicenseManager(t)
	interceptor := LicenseUnaryInterceptor(wrapManager(mgr), nil)

	methods := []string{
		"/scout.v1.WatchService/WatchResources",
		"/scout.v1.ClusterService/ListClusters",
		"/scout.v1.SessionService/AttachPortForward",
	}

	for _, method := range methods {
		_, err := interceptor(context.Background(), nil, unaryInfo(method), mockUnaryHandler)
		if err != nil {
			t.Errorf("%s should pass through, got: %v", method, err)
		}
	}
}

// --- Port-forward license rule ---

// expectAllowed calls the interceptor and asserts the request passes.
func expectAllowed(t *testing.T, mgr *LicenseManager, method string) {
	t.Helper()
	interceptor := LicenseUnaryInterceptor(wrapManager(mgr), nil)
	_, err := interceptor(context.Background(), nil, unaryInfo(method), mockUnaryHandler)
	if err != nil {
		t.Fatalf("%s: expected pass, got %v", method, err)
	}
}

// A hub without a license serves everything: the clusters' data,
// port-forward and user management.
func TestCheckLicense_HubWithoutALicenseServesEverything(t *testing.T) {
	mgr := noLicenseManager(t)
	for _, m := range []string{
		"/scout.v1.ClusterService/ListClusters",
		"/scout.v1.WatchService/WatchResources",
		"/scout.v1.SessionService/CreatePortForward",
		"/scout.v1.SessionService/AttachPortForward",
		"/scout.v1.SessionService/CanPortForward",
		sescoutv1.HubAdminService_KickUser_FullMethodName,
	} {
		expectAllowed(t, mgr, m)
	}
}

// TestCheckLicense_PortForward_Licensed_Allowed verifies any active plan
// grants port-forward.
func TestCheckLicense_PortForward_Licensed_Allowed(t *testing.T) {
	mgr := activeLicenseManager(t)
	for _, m := range []string{
		"/scout.v1.SessionService/CreatePortForward",
		"/scout.v1.SessionService/AttachPortForward",
		"/scout.v1.SessionService/CanPortForward",
	} {
		expectAllowed(t, mgr, m)
	}
}

func TestAttachPortForwardStream_DeploymentBlockStopsHandler(t *testing.T) {
	res := NewResolver(nil, ModeStandalone, nil)
	called := false
	handler := func(_ interface{}, _ grpc.ServerStream) error {
		called = true
		return nil
	}

	err := LicenseStreamInterceptor(res, nil)(
		nil,
		nil,
		streamInfo("/scout.v1.SessionService/AttachPortForward"),
		handler,
	)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("AttachPortForward deployment block code = %s, want %s: %v", status.Code(err), codes.PermissionDenied, err)
	}
	if called {
		t.Fatal("AttachPortForward handler called after deployment-level rejection")
	}
}

// TestCheckLicense_AlwaysAllowed_Passes verifies the alwaysAllowed whitelist
// short-circuits even when no license is loaded.
func TestCheckLicense_AlwaysAllowed_Passes(t *testing.T) {
	mgr := noLicenseManager(t)
	expectAllowed(t, mgr, "/scout.v1.MetaService/SyncDiagnostics")
}

// TestCheckLicense_NilManager_Passes verifies nil mgr (licensing disabled)
// passes everything, port-forward included.
func TestCheckLicense_NilManager_Passes(t *testing.T) {
	expectAllowed(t, nil, "/scout.v1.DiscoveryService/GetTopology")
	expectAllowed(t, nil, "/scout.v1.SessionService/CreatePortForward")
}

// --- Deployment-level block tests ---

// TestIsDeploymentBlocked_TruthTable: only a standalone process built without licensing
// is blocked; a hub is not, with a license or without.
func TestIsDeploymentBlocked_TruthTable(t *testing.T) {
	active := activeLicenseManager(t)

	cases := []struct {
		name string
		res  *Resolver
		want bool
	}{
		{"nil resolver", nil, false},
		{"standalone, no manager → BLOCKED", NewResolver(nil, ModeStandalone, nil), true},
		{"standalone, no license", NewResolver(noLicenseManager(t), ModeStandalone, nil), false},
		{"standalone, active", NewResolver(active, ModeStandalone, nil), false},
	}
	for _, tc := range cases {
		if got := tc.res.IsDeploymentBlocked(); got != tc.want {
			t.Errorf("%s: IsDeploymentBlocked()=%v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestCheckLicense_DeploymentBlock_Unary verifies that a standalone deployment
// with no entitlement denies EVERY method except alwaysAllowed — including the
// ordinary data RPCs (Watch*/List*) — while active deployments are unaffected.
func TestCheckLicense_DeploymentBlock_Unary(t *testing.T) {
	blockedRes := NewResolver(nil, ModeStandalone, nil) // standalone, inactive

	// Ordinary data RPCs are denied under the block.
	blocked := LicenseUnaryInterceptor(blockedRes, nil)
	for _, m := range []string{
		"/scout.v1.WatchService/WatchResources",
		"/scout.v1.ClusterService/ListClusters",
		"/scout.v1.MetaService/SomeUnknownMethod",
	} {
		_, err := blocked(context.Background(), nil, unaryInfo(m), mockUnaryHandler)
		st, _ := status.FromError(err)
		if err == nil || st.Code() != codes.PermissionDenied {
			t.Errorf("blocked deployment: %s expected PermissionDenied, got %v", m, err)
		}
	}

	// alwaysAllowed survives the block (diagnostics + license recovery).
	for _, m := range []string{
		"/scout.v1.MetaService/SyncDiagnostics",
		"/scout.v1.SystemService/GetVersion",
		"/scout.v1.SystemService/GetConfig",
		"/scout.v1.LicenseService/GetStatus",
	} {
		if _, err := blocked(context.Background(), nil, unaryInfo(m), mockUnaryHandler); err != nil {
			t.Errorf("blocked deployment: alwaysAllowed %s should pass, got %v", m, err)
		}
	}

	// Active standalone deployment: non-feature method passes.
	activeRes := NewResolver(activeLicenseManager(t), ModeStandalone, nil)
	activeI := LicenseUnaryInterceptor(activeRes, nil)
	if _, err := activeI(context.Background(), nil, unaryInfo("/scout.v1.WatchService/WatchResources"), mockUnaryHandler); err != nil {
		t.Errorf("active standalone must not be blocked: %v", err)
	}
}

// TestCheckLicense_LicenseExemptPassesTheBlockButStaysEnforced: an admin sees
// the Admins area settings of a blocked process, yet the method is not
// alwaysAllowed, so session enforcement still turns away a blocked user. GetSession,
// which tells the UI who is an admin, is in the same group.
func TestCheckLicense_LicenseExemptPassesTheBlockButStaysEnforced(t *testing.T) {
	blocked := LicenseUnaryInterceptor(NewResolver(nil, ModeStandalone, nil), nil)
	for _, method := range []string{
		sescoutv1.HubAdminService_ListGlobalVariables_FullMethodName,
		sescoutv1.HubSessionService_GetSession_FullMethodName,
	} {
		if _, err := blocked(context.Background(), nil, unaryInfo(method), mockUnaryHandler); err != nil {
			t.Errorf("%s must pass a blocked license: %v", method, err)
		}
		if rpcpolicy.IsAlwaysAllowed(method) {
			t.Errorf("%s must not be alwaysAllowed: that would skip the blocked-user check", method)
		}
	}
	// The hub admin's user management is not exempt: only its
	// settings answer while the license is blocked.
	for _, method := range []string{
		sescoutv1.HubAdminService_KickUser_FullMethodName,
		sescoutv1.HubAdminService_UnblockUser_FullMethodName,
		sescoutv1.HubAdminService_ListBlockedUsers_FullMethodName,
	} {
		if _, err := blocked(context.Background(), nil, unaryInfo(method), mockUnaryHandler); status.Code(err) != codes.PermissionDenied {
			t.Errorf("%s must be blocked with the license, got %v", method, err)
		}
	}
	// What changes the license runs under session enforcement too:
	// a kicked administrator must not reach it.
	for _, method := range sescoutv1.LicenseService_ServiceDesc.Methods {
		full := "/scout.v1.LicenseService/" + method.MethodName
		if want := method.MethodName == "GetStatus"; rpcpolicy.IsAlwaysAllowed(full) != want {
			t.Errorf("alwaysAllowed(%s) = %v, want %v", full, !want, want)
		}
	}
	// Control: an ordinary data method is blocked by the same resolver.
	if _, err := blocked(context.Background(), nil, unaryInfo("/scout.v1.ClusterService/ListClusters"), mockUnaryHandler); status.Code(err) != codes.PermissionDenied {
		t.Errorf("control method must be blocked, got %v", err)
	}
}

// TestCheckLicense_DeploymentBlock_Stream verifies the stream interceptor
// applies the deployment block to Watch* streams (the in-flight data plane).
func TestCheckLicense_DeploymentBlock_Stream(t *testing.T) {
	blockedRes := NewResolver(nil, ModeStandalone, nil)

	blocked := LicenseStreamInterceptor(blockedRes, nil)
	err := blocked(nil, nil, streamInfo("/scout.v1.WatchService/WatchResources"), mockStreamHandler)
	st, _ := status.FromError(err)
	if err == nil || st.Code() != codes.PermissionDenied {
		t.Fatalf("blocked deployment stream: expected PermissionDenied, got %v", err)
	}
}

// --- Stream interceptor tests ---

// TestStreamInterceptor_WithoutLicensePasses: a hub without a license streams everything.
func TestStreamInterceptor_WithoutLicensePasses(t *testing.T) {
	interceptor := LicenseStreamInterceptor(wrapManager(noLicenseManager(t)), nil)
	for _, method := range []string{"/scout.v1.AuthService/GetAllPermissions", "/scout.v1.WatchService/WatchResources"} {
		if err := interceptor(nil, nil, streamInfo(method), mockStreamHandler); err != nil {
			t.Errorf("stream %s must pass without a license: %v", method, err)
		}
	}
}

func TestStreamInterceptorNilManager(t *testing.T) {
	interceptor := LicenseStreamInterceptor(nil, nil)

	err := interceptor(nil, nil, streamInfo("/scout.v1.AuthService/GetAllPermissions"), mockStreamHandler)
	if err != nil {
		t.Errorf("nil manager stream should pass through: %v", err)
	}
}
