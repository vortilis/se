// private_recovery.go holds the panic-recovery interceptors of the private
// listeners (agent registry, enrollment bootstrap): a panic in a handler is
// logged with its stack and becomes Internal without one for the caller. The
// port-forward authority listener has its own copy (pfauthority).
package gatewayserver

import (
	"context"
	"runtime/debug"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"vortilis.com/vorpilot/internal/observability/ops"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

func privateRecoveryUnary(log *logpkg.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (response any, err error) {
		defer func() {
			if recovered := recover(); recovered != nil {
				ops.CountRecoveredPanic("gateway_private_listener")
				log.TypedErrorf(logpkg.LogTypeGRPC, "private listener panic in %s: %v\n%s", info.FullMethod, recovered, debug.Stack())
				err = status.Error(codes.Internal, "internal error")
			}
		}()
		return handler(ctx, req)
	}
}

func privateRecoveryStream(log *logpkg.Logger) grpc.StreamServerInterceptor {
	return func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) (err error) {
		defer func() {
			if recovered := recover(); recovered != nil {
				ops.CountRecoveredPanic("gateway_private_listener")
				log.TypedErrorf(logpkg.LogTypeGRPC, "private listener panic in %s: %v\n%s", info.FullMethod, recovered, debug.Stack())
				err = status.Error(codes.Internal, "internal error")
			}
		}()
		return handler(srv, stream)
	}
}
