// hub_admin_sign_in.go is the Admins area's "Sign-in" part of HubAdminService:
// who may sign in on a hub with UserGroups — the policy
// document's signIn section (visibility/sign_in.go), a default and per-user
// entries, with compare-and-swap on the document's revision.
//
// A write that would keep the calling admin out is refused: an admin of an
// identity provider without groups is an admin only through their object, and
// a policy that requires one of everybody would otherwise lock the last admin
// out of the page that turns it back. The check uses the caller's own object
// and the new policy; with UserGroups off a write is refused, as it would have
// no effect.
package rpc

import (
	"context"
	"errors"
	"fmt"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// SignInPolicyStore is the policy store's sign-in surface (*visibility.Store).
type SignInPolicyStore interface {
	Snapshot() *visibility.Snapshot
	SetSignIn(ctx context.Context, policy visibility.SignInPolicy, expectedRevision string) (string, error)
}

// WithSignIn gives the service the policy store and the UserGroups source
// (nil with UserGroups off); without it the sign-in methods answer
// Unavailable.
func (s *HubAdminService) WithSignIn(policy SignInPolicyStore, groups UserGroupsReader) *HubAdminService {
	s.signInPolicy, s.userGroups = policy, groups
	return s
}

var errSignInPolicyNotLoaded = status.Error(codes.Unavailable, "the policy is not loaded yet")

// GetUserGroupsSignIn returns the sign-in section.
func (s *HubAdminService) GetUserGroupsSignIn(ctx context.Context, _ *sescoutv1.GetUserGroupsSignInRequest) (*sescoutv1.GetUserGroupsSignInResponse, error) {
	if !s.isAdmin(ctx) {
		return nil, errHubAdminRequired
	}
	if s.signInPolicy == nil {
		return nil, errSignInPolicyNotLoaded
	}
	snapshot := s.signInPolicy.Snapshot()
	if !snapshot.Loaded() {
		return nil, errSignInPolicyNotLoaded
	}
	policy, err := snapshot.SignIn()
	invalid := ""
	if err != nil {
		// An invalid section reads as the default, so an admin can replace it;
		// the answer says it is refused, as the guard refuses everyone without
		// an object meanwhile.
		policy, invalid = visibility.SignInPolicy{Default: visibility.SignInAny}, err.Error()
	}
	enabled := s.userGroups != nil
	return &sescoutv1.GetUserGroupsSignInResponse{
		UserGroupsEnabled: enabled,
		Revision:          snapshot.Revision(),
		SignIn:            signInToProto(policy),
		CallerHasObject:   enabled && s.callerHasObject(identity.UserFromContext(ctx)),
		InvalidSection:    invalid,
	}, nil
}

// SetUserGroupsSignIn replaces the sign-in section with compare-and-swap.
func (s *HubAdminService) SetUserGroupsSignIn(ctx context.Context, req *sescoutv1.SetUserGroupsSignInRequest) (*sescoutv1.SetUserGroupsSignInResponse, error) {
	if !s.isAdmin(ctx) {
		return nil, errHubAdminRequired
	}
	if s.signInPolicy == nil {
		return nil, errSignInPolicyNotLoaded
	}
	if s.userGroups == nil {
		return nil, status.Error(codes.FailedPrecondition, "UserGroups are turned off on this hub (scout.userGroups.enabled)")
	}
	policy, err := signInFromProto(req.GetSignIn())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	caller := identity.UserFromContext(ctx)
	if policy.RequiresObject(caller) && !s.callerHasObject(caller) {
		return nil, status.Error(codes.FailedPrecondition, "this would keep you out: you have no UserGroups object; give yourself one, or add yourself as a user who signs in without one")
	}
	revision, err := s.signInPolicy.SetSignIn(ctx, policy, req.GetExpectedRevision())
	switch {
	case errors.Is(err, visibility.ErrRevisionMismatch):
		return nil, status.Error(codes.Aborted, "the policy changed meanwhile; reload and try again")
	case errors.Is(err, visibility.ErrInvalidSignInPolicy):
		return nil, status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, visibility.ErrDocumentUnreadable):
		return nil, status.Error(codes.FailedPrecondition, "the stored policy document is unreadable")
	case errors.Is(err, visibility.ErrDocumentTooLarge):
		return nil, status.Error(codes.ResourceExhausted, err.Error())
	case err != nil:
		return nil, status.Error(codes.Unavailable, "writing the policy failed")
	}
	if s.log != nil {
		s.log.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
			"admin": caller, "default": string(policy.ModeFor("")), "users": len(policy.Users),
		}).Info("UserGroups: the sign-in policy changed")
	}
	return &sescoutv1.SetUserGroupsSignInResponse{Revision: revision}, nil
}

// callerHasObject reports whether user has a valid UserGroups object.
func (s *HubAdminService) callerHasObject(user string) bool {
	if s.userGroups == nil || user == "" {
		return false
	}
	ug, err := s.userGroups.Of(user)
	return err == nil && ug != nil
}

func signInModeToProto(mode visibility.SignInMode) sescoutv1.UserGroupsSignInMode {
	if mode == visibility.SignInObjectRequired {
		return sescoutv1.UserGroupsSignInMode_USER_GROUPS_SIGN_IN_MODE_OBJECT_REQUIRED
	}
	return sescoutv1.UserGroupsSignInMode_USER_GROUPS_SIGN_IN_MODE_ANY
}

func signInToProto(policy visibility.SignInPolicy) *sescoutv1.UserGroupsSignIn {
	out := &sescoutv1.UserGroupsSignIn{
		DefaultMode: signInModeToProto(policy.ModeFor("")),
		Users:       make(map[string]sescoutv1.UserGroupsSignInMode, len(policy.Users)),
	}
	if policy.Default != "" {
		out.DefaultMode = signInModeToProto(policy.Default)
	}
	for user, mode := range policy.Users {
		out.Users[user] = signInModeToProto(mode)
	}
	return out
}

// signInFromProto converts a requested policy: the default may be
// UNSPECIFIED (any), an entry may not; names are normalized, and two that
// normalize alike must agree.
func signInFromProto(in *sescoutv1.UserGroupsSignIn) (visibility.SignInPolicy, error) {
	out := visibility.SignInPolicy{Default: visibility.SignInAny, Users: make(map[string]visibility.SignInMode, len(in.GetUsers()))}
	switch in.GetDefaultMode() {
	case sescoutv1.UserGroupsSignInMode_USER_GROUPS_SIGN_IN_MODE_UNSPECIFIED, sescoutv1.UserGroupsSignInMode_USER_GROUPS_SIGN_IN_MODE_ANY:
	case sescoutv1.UserGroupsSignInMode_USER_GROUPS_SIGN_IN_MODE_OBJECT_REQUIRED:
		out.Default = visibility.SignInObjectRequired
	default:
		return visibility.SignInPolicy{}, errors.New("unknown sign-in default")
	}
	for user, mode := range in.GetUsers() {
		var signIn visibility.SignInMode
		switch mode {
		case sescoutv1.UserGroupsSignInMode_USER_GROUPS_SIGN_IN_MODE_ANY:
			signIn = visibility.SignInAny
		case sescoutv1.UserGroupsSignInMode_USER_GROUPS_SIGN_IN_MODE_OBJECT_REQUIRED:
			signIn = visibility.SignInObjectRequired
		default:
			return visibility.SignInPolicy{}, fmt.Errorf("the sign-in of %q needs a mode", user)
		}
		key := visibility.NormalizeSignInUser(user)
		if previous, seen := out.Users[key]; seen && previous != signIn {
			return visibility.SignInPolicy{}, fmt.Errorf("the sign-in of %q is set twice with different modes", key)
		}
		out.Users[key] = signIn
	}
	return out, out.Validate()
}
