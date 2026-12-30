// groups_source.go is where the guard takes a user's groups from when they do
// not come from the ID token: the user's UserGroups object,
// written by the admin's reconciler (usergroups.Source). While the object
// exists its groups replace the token's in the request context, so every
// reader of the context — the admin decision, visibility, the impersonation,
// GetSession, the scope of a stream — sees them without knowing where they
// came from. GroupsFromObject tells GetSession that they did.
package oidc

import (
	"context"
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"vortilis.com/vorpilot/internal/enterprise/usergroups"
)

// GroupsSource gives a user's groups from outside the ID token: found is
// false when the user has none there; an error refuses the request (an
// invalid object, a user who may not sign in without one, a cache not synced
// yet) rather than fall back to the token's groups.
type GroupsSource interface {
	GroupsOf(user string) (groups []string, found bool, err error)
}

// ErrUserGroupsRequired is a GroupsSource's answer for a user who may sign
// in only with a UserGroups object and has none (the policy's sign-in
// section).
var ErrUserGroupsRequired = errors.New("the user may sign in only with a UserGroups object")

// Messages of the guard's refusals over the groups source.
const (
	invalidUserGroupsMessage  = "the groups an administrator set for you are invalid; ask an administrator"
	userGroupsRequiredMessage = "you can sign in once an administrator has set your groups; ask an administrator"
	userGroupsNotReadyMessage = "VorPilot is starting; try again in a moment"
)

// GroupsRefusal is the guard's status for a GroupsSource error that refuses
// the user — an invalid object, or a user who may not sign in without one —
// and nil for any other error: a source not ready yet refuses nobody.
func GroupsRefusal(err error) error {
	switch {
	case errors.Is(err, usergroups.ErrInvalid):
		return status.Error(codes.PermissionDenied, invalidUserGroupsMessage)
	case errors.Is(err, ErrUserGroupsRequired):
		return status.Error(codes.PermissionDenied, userGroupsRequiredMessage)
	}
	return nil
}

type groupsFromObjectKey struct{}

// withGroupsFromObject marks ctx's groups as an administrator's.
func withGroupsFromObject(ctx context.Context) context.Context {
	return context.WithValue(ctx, groupsFromObjectKey{}, true)
}

// GroupsFromObject reports whether the groups of ctx's caller come from the
// caller's UserGroups object rather than the ID token.
func GroupsFromObject(ctx context.Context) bool {
	fromObject, _ := ctx.Value(groupsFromObjectKey{}).(bool)
	return fromObject
}
