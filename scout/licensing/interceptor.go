// interceptor.go provides gRPC unary + stream interceptors for license enforcement.
// Nil-safe: nil resolver = pass through (zero overhead when licensing disabled).
// Placed BEFORE logging interceptor — rejected requests don't pollute logs.
// Interceptor logs rejections via TypedWarn.
//
// One rule, the deployment block: a standalone process put together without licensing
// serves nothing. A hub always has licensing and works without a license too,
// so no user meets it: it is the guard against a wiring mistake.
// There are no per-feature tiers.
package licensing

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"vortilis.com/vorpilot/internal/enterprise/rpcpolicy"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// licenseExempt are methods that skip only the license check: unlike the
// always-allowed set (rpcpolicy) they stay under session enforcement, so a blocked user is still
// turned away. ListGlobalVariables
// lets an admin see the settings of a blocked process; it checks for an admin
// itself. GetSession tells the UI who
// is signed in and whether they are that admin. The hub admin's user management
// is not exempt.
var licenseExempt = map[string]bool{
	"/scout.v1.HubAdminService/ListGlobalVariables": true,
	"/scout.v1.HubSessionService/GetSession":        true,
}

// LicenseUnaryInterceptor returns a unary interceptor that checks license state.
// Nil resolver = all methods pass through (licensing disabled).
func LicenseUnaryInterceptor(res *Resolver, log *logpkg.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
		if err := checkLicense(res, log, info.FullMethod); err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

// LicenseStreamInterceptor returns a stream interceptor that checks license state.
// Nil resolver = all methods pass through (licensing disabled).
func LicenseStreamInterceptor(res *Resolver, log *logpkg.Logger) grpc.StreamServerInterceptor {
	return func(srv interface{}, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if err := checkLicense(res, log, info.FullMethod); err != nil {
			return err
		}
		return handler(srv, stream)
	}
}

// checkLicense performs the license check for a given method.
func checkLicense(res *Resolver, log *logpkg.Logger, method string) error {
	// Nil resolver = licensing disabled, pass through
	if res == nil {
		return nil
	}

	// Always allowed methods skip check
	if rpcpolicy.IsAlwaysAllowed(method) || licenseExempt[method] {
		return nil
	}

	// Deployment-level block. A blocked process must serve NOTHING
	// beyond alwaysAllowed and licenseExempt — the port-forward RPCs and every
	// Watch*/data RPC included. It sits AFTER both sets, so diagnostics and the
	// admin's view of the settings still work. PermissionDenied, not another code:
	// vorpf treats it as final and stops retrying.
	if res.IsDeploymentBlocked() {
		if log != nil {
			log.TypedWarnf(logpkg.LogTypeLicensing, "blocked %s: deployment not entitled", method)
		}
		return status.Errorf(codes.PermissionDenied, "deployment not licensed")
	}
	return nil
}
