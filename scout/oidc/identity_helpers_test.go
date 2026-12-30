// identity_helpers_test.go bridges the oidc tests to the identity and
// clusteraccess packages: the context helpers live there, and
// the tests give them short names for building and reading an identity. The
// with* helpers set one value, keeping the other identity values; withGroups and
// withAccessToken write a verified identity as the guard does, so they drop an
// informer mark.
package oidc

import (
	"context"

	"vortilis.com/vorpilot/internal/clusteraccess"
	"vortilis.com/vorpilot/internal/identity"
)

var (
	UserFromContext        = identity.UserFromContext
	GroupsFromContext      = identity.GroupsFromContext
	AccessTokenFromContext = identity.AccessTokenFromContext
	ContextWithIdentity    = identity.ContextWithIdentity
	// ScopeStreamCluster is the handler's call that binds a stream to a cluster.
	ScopeStreamCluster = clusteraccess.ScopeStream
)

// withUser sets the user, keeping the groups and the access token.
func withUser(ctx context.Context, user string) context.Context {
	return identity.ContextWithIdentity(ctx, user, nil)
}

// withGroups sets the groups, keeping the user and the access token.
func withGroups(ctx context.Context, groups []string) context.Context {
	return identity.ContextWithVerifiedToken(ctx, identity.UserFromContext(ctx), groups, identity.IssuedAtFromContext(ctx), "")
}

// withAccessToken sets the access token, keeping the user and the groups.
func withAccessToken(ctx context.Context, token string) context.Context {
	return identity.ContextWithVerifiedToken(ctx, identity.UserFromContext(ctx), identity.GroupsFromContext(ctx), identity.IssuedAtFromContext(ctx), token)
}
