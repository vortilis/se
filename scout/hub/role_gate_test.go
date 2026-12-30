// role_gate_test.go verifies scout-pf's allowlist: exact methods pass, the rest
// is refused before the handler, and the link opens the public chain on that
// role only.
package hub

import (
	"context"
	"maps"
	"slices"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/leaderconfig"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
)

func TestPortForwardPublicMethods_AreExactlyThese(t *testing.T) {
	want := []string{
		"/scout.v1.SessionService/AttachPortForward",
		"/scout.v1.SessionService/CanPortForward",
		"/scout.v1.SessionService/CloseSession",
		"/scout.v1.SessionService/CreatePortForward",
		"/scout.v1.SessionService/ListExposedPorts",
		"/scout.v1.SessionService/ListPortForwardSessions",
		"/scout.v1.SessionService/ResolveServiceEndpoints",
	}
	if got := slices.Sorted(maps.Keys(portForwardPublicMethods)); !slices.Equal(got, want) {
		t.Fatalf("scout-pf serves %v, want %v", got, want)
	}
}

func TestPortForwardRoleUnaryInterceptor_RefusesTheRestBeforeHandler(t *testing.T) {
	tests := []struct {
		method      string
		wantCode    codes.Code
		wantHandler bool
	}{
		{"/scout.v1.SessionService/CreatePortForward", codes.OK, true},
		{"/scout.v1.SessionService/AttachPortForward", codes.OK, true},
		{"/scout.v1.SessionService/CloseSession", codes.OK, true},
		{"/scout.v1.LicenseService/Activate", codes.FailedPrecondition, false},
		{"/scout.v1.HubSessionService/GetSession", codes.FailedPrecondition, false},
		{"/scout.v1.HubAdminService/KickUser", codes.FailedPrecondition, false},
		{"/scout.v1.SessionService/CreateExecSession", codes.FailedPrecondition, false},
		{"/scout.v1.SessionService/CloseExecSession", codes.FailedPrecondition, false},
	}
	for _, test := range tests {
		t.Run(test.method, func(t *testing.T) {
			called := false
			_, err := portForwardRoleUnaryInterceptor()(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: test.method}, func(context.Context, any) (any, error) {
				called = true
				return nil, nil
			})
			if got := status.Code(err); got != test.wantCode {
				t.Fatalf("code = %v, want %v", got, test.wantCode)
			}
			if called != test.wantHandler {
				t.Fatalf("handler called = %v, want %v", called, test.wantHandler)
			}
		})
	}
}

func TestPortForwardRoleStreamInterceptor_RejectsBeforeHandler(t *testing.T) {
	called := false
	err := portForwardRoleStreamInterceptor()(nil, nil, &grpc.StreamServerInfo{FullMethod: "/scout.v1.ClusterService/WatchClusters"}, func(any, grpc.ServerStream) error {
		called = true
		return nil
	})
	if status.Code(err) != codes.FailedPrecondition || called {
		t.Fatalf("err=%v called=%v", err, called)
	}
}

// TestInterceptors_PortForwardRoleOpensTheChain: on scout-pf the allowlist is
// the first link before the policy; on the main Scout there is none.
func TestInterceptors_PortForwardRoleOpensTheChain(t *testing.T) {
	cfg := enrollmentConfig()
	cfg.ProcessRole = pfconfig.Role
	parts, err := buildAuthParts(outsideCluster(app.PrepareDeps{Config: cfg, Log: quietLogger(t)}), oidcSettings{}, *leaderconfig.Default())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(parts.release)
	links := parts.interceptors(nil)
	if len(links.BeforePolicyUnary) != 1 || len(links.BeforePolicyStream) != 1 {
		t.Fatalf("scout-pf links = %d/%d, want the allowlist on both", len(links.BeforePolicyUnary), len(links.BeforePolicyStream))
	}
	handler := func(context.Context, any) (any, error) { return "ok", nil }
	if _, err := links.BeforePolicyUnary[0](context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: "/scout.v1.HubSessionService/GetSession"}, handler); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("GetSession on scout-pf: %v, want FailedPrecondition", err)
	}

	cfg.ProcessRole = config.ProcessRoleDefault
	main, err := buildAuthParts(outsideCluster(app.PrepareDeps{Config: cfg, Log: quietLogger(t)}), oidcSettings{}, *leaderconfig.Default())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(main.release)
	if links := main.interceptors(nil); len(links.BeforePolicyUnary) != 0 || len(links.BeforePolicyStream) != 0 {
		t.Fatal("the main Scout without leader election has a link before the policy")
	}
}
