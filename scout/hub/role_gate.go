// role_gate.go is scout-pf's allowlist of public methods: the dedicated
// port-forward runtime serves port-forward and nothing else, and refuses the
// rest before leadership, licensing, OIDC, logging, or any handler side effect.
// It is the first link of the core's public chain on that role (BeforePolicy,
// auth.go). The core alone refuses the scout-pf role altogether.
package hub

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var portForwardPublicMethods = map[string]struct{}{
	"/scout.v1.SessionService/CreatePortForward":       {},
	"/scout.v1.SessionService/AttachPortForward":       {},
	"/scout.v1.SessionService/CanPortForward":          {},
	"/scout.v1.SessionService/ListExposedPorts":        {},
	"/scout.v1.SessionService/ResolveServiceEndpoints": {},
	"/scout.v1.SessionService/ListPortForwardSessions": {},
	"/scout.v1.SessionService/CloseSession":            {},
}

func checkPortForwardMethod(method string) error {
	if _, allowed := portForwardPublicMethods[method]; allowed {
		return nil
	}
	return status.Error(codes.FailedPrecondition, "method is unavailable on the port-forward runtime")
}

// portForwardRoleUnaryInterceptor refuses a method outside the allowlist.
func portForwardRoleUnaryInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if err := checkPortForwardMethod(info.FullMethod); err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

// portForwardRoleStreamInterceptor applies the same allowlist to streams.
func portForwardRoleStreamInterceptor() grpc.StreamServerInterceptor {
	return func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if err := checkPortForwardMethod(info.FullMethod); err != nil {
			return err
		}
		return handler(srv, stream)
	}
}
