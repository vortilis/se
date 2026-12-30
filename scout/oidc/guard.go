// guard.go provides gRPC unary + stream interceptors for OIDC authentication enforcement.
// Placed between licensing interceptor and logging interceptor in chain.
// Extracts user/groups from gRPC metadata and stores in context; refuses user
// names in the Kubernetes-reserved system: namespace or with spaces around
// them. While the user has a UserGroups object (groups_source.go) its groups
// are the ones stored, never the token's; an invalid object, or no object where
// the sign-in policy requires one, is PermissionDenied and a source not synced
// yet Unavailable.
// ObserveTokenGroups lets the hub hear the token's groups of every caller let
// in without an object (sessions opened with groups the
// identity provider no longer gives are closed by it).
package oidc

import (
	"context"
	"errors"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/syntheticusers"
	"vortilis.com/vorpilot/internal/identity"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// oidcAllowList contains methods that skip OIDC check.
// Package-level var allocated once at init, never modified. Map lookup is O(1) per request.
//
// LicenseService is not here: what it does and tells depends on whether the
// caller is an administrator, and without this guard its handlers would see no
// caller at all.
var oidcAllowList = map[string]bool{
	"/scout.v1.MetaService/SyncDiagnostics":      true,
	"/scout.v1.SystemService/GetVersion":         true,
	"/scout.v1.SessionService/AttachPortForward": true,

	// gRPC reflection: metadata-only (service / method names, message
	// schemas), all derivable from the public .proto files anyway. Required
	// for grpcurl / grpcui descriptor discovery; the actual RPCs they invoke
	// remain gated. Both v1 and the legacy v1alpha entry points are listed.
	"/grpc.reflection.v1.ServerReflection/ServerReflectionInfo":      true,
	"/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo": true,
}

// reservedUserNameMessage answers a verified identity whose user name starts
// with identity.KubernetesReservedPrefix. The claim value is not echoed.
const reservedUserNameMessage = "user names starting with \"system:\" are reserved by Kubernetes; ask the identity provider administrator for another name"

// reservedReviewUserMessage answers a verified identity named as one of the
// users Scout acts as itself (syntheticusers).
const reservedReviewUserMessage = "this user name is reserved by VorPilot; ask the identity provider administrator for another name"

// spacedUserNameMessage answers a verified identity whose user name starts or
// ends with white space.
const spacedUserNameMessage = "user names cannot start or end with a space; ask the identity provider administrator for another name"

// GuardOption adjusts the OIDC interceptors.
type GuardOption func(*guardOptions)

type guardOptions struct {
	observe func(user string, groups []string, issuedAt time.Time)
}

// ObserveTokenGroups has observe hear the user, the token's groups and the
// token's iat (zero when it has none: how fresh the groups are) of every
// request the guard lets in with them — never for a caller whose groups come
// from a UserGroups object, nor for a refused one. It runs on the request
// path: it must be quick and must not block; groups are the context's,
// read-only.
func ObserveTokenGroups(observe func(user string, groups []string, issuedAt time.Time)) GuardOption {
	return func(o *guardOptions) { o.observe = observe }
}

func newGuardOptions(opts []GuardOption) guardOptions {
	var o guardOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	return o
}

// OIDCUnaryInterceptor returns a unary interceptor that enforces OIDC authentication.
// groups is the UserGroups source, nil without one.
func OIDCUnaryInterceptor(cfg *oidcconfig.Config, verifier *Verifier, groups GroupsSource, log *logpkg.Logger, opts ...GuardOption) grpc.UnaryServerInterceptor {
	o := newGuardOptions(opts)
	return func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
		newCtx, err := checkOIDC(cfg, verifier, groups, o, log, ctx, info.FullMethod)
		if err != nil {
			return nil, err
		}
		return handler(newCtx, req) // enriched context, NOT original ctx
	}
}

// OIDCStreamInterceptor returns a stream interceptor that enforces OIDC authentication.
// groups is the UserGroups source, nil without one.
func OIDCStreamInterceptor(cfg *oidcconfig.Config, verifier *Verifier, groups GroupsSource, log *logpkg.Logger, opts ...GuardOption) grpc.StreamServerInterceptor {
	o := newGuardOptions(opts)
	return func(srv interface{}, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		newCtx, err := checkOIDC(cfg, verifier, groups, o, log, stream.Context(), info.FullMethod)
		if err != nil {
			return err
		}
		return handler(srv, &wrappedStream{ServerStream: stream, ctx: newCtx})
	}
}

// checkOIDC performs the OIDC check for a given method.
// Returns enriched context with user/groups on success.
func checkOIDC(cfg *oidcconfig.Config, verifier *Verifier, source GroupsSource, opts guardOptions, log *logpkg.Logger, ctx context.Context, method string) (context.Context, error) {
	// Allow-listed methods skip OIDC check
	if oidcAllowList[method] {
		return ctx, nil
	}

	// A guard without its settings lets nobody in.
	if cfg == nil || verifier == nil {
		return rejectOIDC(log, ctx, method)
	}

	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return rejectOIDC(log, ctx, method)
	}
	rawToken, ok := bearerIDToken(md.Get("authorization"))
	if !ok {
		return rejectOIDC(log, ctx, method)
	}
	claims, err := verifier.Verify(ctx, rawToken)
	if err != nil {
		return refuseToken(log, ctx, method, err)
	}
	// HTTP/1.1 sends the impersonation header without the spaces around its
	// value, so the cluster would see the name without them: another person, or
	// one of the reserved names below. PermissionDenied as for those.
	if claims.Email != strings.TrimSpace(claims.Email) {
		if log != nil {
			log.TypedWarnf(logpkg.LogTypeAuth, "blocked %s: user name with spaces around it", method)
		}
		return ctx, status.Error(codes.PermissionDenied, spacedUserNameMessage)
	}
	// A Kubernetes-reserved user name would be impersonated with its built-in
	// meaning (system:serviceaccount:<ns>:<name> gets that account's rights).
	// The token itself is valid, so this is PermissionDenied, not
	// Unauthenticated: the latter sends the browser back to sign-in, which a
	// live IdP session answers with the same name — a redirect loop.
	if strings.HasPrefix(claims.Email, identity.KubernetesReservedPrefix) {
		if log != nil {
			log.TypedWarnf(logpkg.LogTypeAuth, "blocked %s: user name in the Kubernetes-reserved %q namespace", method, identity.KubernetesReservedPrefix)
		}
		return ctx, status.Error(codes.PermissionDenied, reservedUserNameMessage)
	}
	// The access-review user: a person by that name would share the
	// bindings an administrator made for Scout's reviews, and the reviews would
	// pick up that person's own bindings.
	// The groups-set informer user likewise: bindings made for it
	// would follow a person by that name, and every groups-set informer would
	// read with that person's own bindings.
	if syntheticusers.Is(claims.Email) {
		if log != nil {
			log.TypedWarnf(logpkg.LogTypeAuth, "blocked %s: user name reserved for VorPilot", method)
		}
		return ctx, status.Error(codes.PermissionDenied, reservedReviewUserMessage)
	}

	// Extract access token for introspection
	// Not required: missing token = introspection skipped for this session
	accessToken := ""
	if cfg.AccessTokenHeader != "" {
		if tokenValues := md.Get(cfg.AccessTokenHeader); len(tokenValues) > 0 {
			accessToken = tokenValues[0]
		}
	}

	groups, fromObject, err := groupsOf(source, claims, log, method)
	if err != nil {
		return ctx, err
	}
	ctx = identity.ContextWithVerifiedToken(ctx, claims.Email, groups, claims.IssuedAt, accessToken)
	if fromObject {
		ctx = withGroupsFromObject(ctx)
	} else if opts.observe != nil {
		opts.observe(claims.Email, groups, claims.IssuedAt)
	}
	return ctx, nil
}

// groupsOf is the caller's groups: their UserGroups object's while it exists,
// else the token's. An invalid object is PermissionDenied (not
// Unauthenticated: a sign-in would answer with the same user, a redirect
// loop), a source not synced yet Unavailable; neither falls back to the
// token's groups.
func groupsOf(source GroupsSource, claims Claims, log *logpkg.Logger, method string) ([]string, bool, error) {
	if source == nil {
		return claims.Groups, false, nil
	}
	groups, found, err := source.GroupsOf(claims.Email)
	if refusal := GroupsRefusal(err); refusal != nil {
		if log != nil {
			// The error names the object and why it is refused.
			log.TypedWarnf(logpkg.LogTypeAuth, "blocked %s for %s: %v", method, claims.Email, err)
		}
		return nil, false, refusal
	}
	switch {
	case err != nil:
		return nil, false, status.Error(codes.Unavailable, userGroupsNotReadyMessage)
	case found:
		return groups, true, nil
	}
	return claims.Groups, false, nil
}

func bearerIDToken(values []string) (string, bool) {
	if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") {
		return "", false
	}
	rawToken := strings.TrimPrefix(values[0], "Bearer ")
	if rawToken == "" || strings.ContainsAny(rawToken, " \t\r\n,") {
		return "", false
	}
	return rawToken, true
}

func rejectOIDC(log *logpkg.Logger, ctx context.Context, method string) (context.Context, error) {
	if log != nil {
		log.TypedWarnf(logpkg.LogTypeAuth, "blocked %s: invalid OIDC ID token", method)
	}
	return ctx, status.Error(codes.Unauthenticated, "OIDC authentication required")
}

// refuseToken answers a token the verifier refused. Unauthenticated sends the
// browser to sign in again, so it is only for what another sign-in can mend: a
// provider that does not answer is Unavailable, and a token whose claims do not
// fit PermissionDenied, since a live session at the provider would bring the same
// one in an endless loop.
func refuseToken(log *logpkg.Logger, ctx context.Context, method string, err error) (context.Context, error) {
	var claims *unusableTokenError
	unavailable := errors.Is(err, errKeysUnavailable)
	if !unavailable && !errors.As(err, &claims) {
		return rejectOIDC(log, ctx, method)
	}
	if log != nil {
		log.TypedWarnf(logpkg.LogTypeAuth, "blocked %s: %v", method, err)
	}
	if unavailable {
		return ctx, status.Error(codes.Unavailable, "the hub cannot reach the identity provider to check the sign-in; try again in a moment")
	}
	return ctx, status.Error(codes.PermissionDenied, "the hub cannot use this sign-in: "+claims.reason+"; tell the hub's administrator")
}

// wrappedStream wraps grpc.ServerStream to propagate enriched context.
// The logger's own wrapper is unexported, in another package.
type wrappedStream struct {
	grpc.ServerStream
	ctx context.Context
}

// Context returns the enriched context with OIDC identity.
func (s *wrappedStream) Context() context.Context {
	return s.ctx
}
