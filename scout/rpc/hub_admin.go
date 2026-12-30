// hub_admin.go implements scout.v1.HubAdminService, the Admins area of a hub
// with an OIDC guard: blocking, unblocking and listing blocked users over the
// policy document (visibility/access.go), and the hub settings the "Global
// variables" tab shows; who may sign in with UserGroups is
// hub_admin_sign_in.go, the seats are hub_admin_seats.go.
//
// Every method is for admins of the guard (oidcconfig.Config.IsAdmin) and
// answers PermissionDenied to anyone else and on a hub without a guard (no
// config). Kick, unblock and list-blocked are served by the leader (the
// leadership interceptor), which ends port-forwards and seats with a block;
// ListGlobalVariables answers on any replica with the answer that replica
// built at start (adminvars.Response, with its own name).
//
// The document is written first and access is closed after it, in this process
// before the answer and in the others as they see the change. A write that
// failed closes nothing: the administrator is told, never shown a block that
// is not there.
package rpc

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// HubAccess is whom administrators keep out (*visibility.Store).
type HubAccess interface {
	Snapshot() *visibility.Snapshot
	Block(ctx context.Context, user, by string, at time.Time) error
	Unblock(ctx context.Context, user, by string) error
	Release(ctx context.Context, user, by string, until time.Time) error
}

// HubAdminService serves scout.v1.HubAdminService.
type HubAdminService struct {
	sescoutv1.UnimplementedHubAdminServiceServer

	cfg       *oidcconfig.Config                     // the guard's settings; nil = no guard, everyone refused
	variables *sescoutv1.ListGlobalVariablesResponse // this replica's settings, built once
	log       *logpkg.Logger
	// access keeps the blocks and holds, closeAccess closes in this process
	// what the user it names has open; nil until SetAccess.
	access      HubAccess
	closeAccess func(user string)
	// signInPolicy and userGroups serve the sign-in methods
	// (hub_admin_sign_in.go); nil until WithSignIn.
	signInPolicy SignInPolicyStore
	userGroups   UserGroupsReader
	// seats and kubectl serve the seat methods (hub_admin_seats.go).
	seats   HubSeats
	kubectl KubectlLeases
}

var errHubAdminRequired = status.Error(codes.PermissionDenied, "admin access required")

// NewHubAdminService returns the service over the guard's settings cfg (nil
// on a hub without a guard) and this replica's settings answer variables,
// unused without a guard.
func NewHubAdminService(cfg *oidcconfig.Config, variables *sescoutv1.ListGlobalVariablesResponse, log *logpkg.Logger) *HubAdminService {
	return &HubAdminService{cfg: cfg, variables: variables, log: log}
}

// SetAccess installs the policy's blocks and holds and what closes a user's
// access in this process after one was written. Without it — a Scout outside a
// cluster has no policy — nobody is blocked, and blocking and freeing a seat
// answer FailedPrecondition. Call before the server serves.
func (s *HubAdminService) SetAccess(access HubAccess, closeAccess func(user string)) {
	s.access, s.closeAccess = access, closeAccess
}

var errNoAccessPolicy = status.Error(codes.FailedPrecondition, "this hub keeps no policy to record it in: it does not run in a cluster")

// accessWriteError is the answer to a write of the access section that failed;
// what says what was asked for.
func (s *HubAdminService) accessWriteError(what string, err error) error {
	if s.log != nil {
		s.log.TypedErrorf(logpkg.LogTypeAuth, "%s failed: %v", what, err)
	}
	switch {
	case errors.Is(err, visibility.ErrCallerBlocked):
		return status.Error(codes.PermissionDenied, oidc.ErrUserBlocked.Error())
	case errors.Is(err, visibility.ErrInvalidAccessUser):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, visibility.ErrAccessUnreadable):
		return status.Errorf(codes.FailedPrecondition, "nothing was changed: %v; fix it in the Secret %s", err, visibility.SecretName)
	case errors.Is(err, visibility.ErrDocumentUnreadable):
		return unreadableStatus(err)
	case errors.Is(err, visibility.ErrDocumentTooLarge):
		return status.Error(codes.ResourceExhausted, err.Error())
	}
	return status.Error(codes.Unavailable, "the change could not be saved; check the list and try again")
}

// isAdmin reports whether the caller is an admin of the guard; false without one.
func (s *HubAdminService) isAdmin(ctx context.Context) bool {
	return s.cfg != nil && s.cfg.IsAdmin(ctx)
}

// KickUser blocks the user until UnblockUser, closes what they have open and
// ends their kubectl lease. kubectl is refused by the block itself; the lease
// is ended so that it does not come back with an unblock.
func (s *HubAdminService) KickUser(ctx context.Context, req *sescoutv1.KickUserRequest) (*sescoutv1.KickUserResponse, error) {
	if !s.isAdmin(ctx) {
		return nil, errHubAdminRequired
	}
	if s.access == nil {
		return nil, errNoAccessPolicy
	}
	email, admin := normalizeEmail(req.GetEmail()), normalizeEmail(identity.UserFromContext(ctx))
	switch email {
	case "":
		return nil, status.Error(codes.InvalidArgument, "email is required")
	case admin:
		return nil, status.Error(codes.InvalidArgument, "you cannot block yourself")
	}
	if err := s.access.Block(ctx, email, admin, time.Now()); err != nil {
		return nil, s.accessWriteError("blocking "+email, err)
	}
	s.closeAccess(email)
	s.logAdmin(ctx, "kicked_user", email, "KickUser request processed")
	if s.endKubectl(ctx, email) != nil {
		return nil, status.Error(codes.Unavailable, "the user is blocked, but ending their kubectl lease failed; block them again to retry")
	}
	return &sescoutv1.KickUserResponse{}, nil
}

// UnblockUser lifts the user's block.
func (s *HubAdminService) UnblockUser(ctx context.Context, req *sescoutv1.UnblockUserRequest) (*sescoutv1.UnblockUserResponse, error) {
	if !s.isAdmin(ctx) {
		return nil, errHubAdminRequired
	}
	if s.access == nil {
		return nil, errNoAccessPolicy
	}
	email := normalizeEmail(req.GetEmail())
	if email == "" {
		return nil, status.Error(codes.InvalidArgument, "email is required")
	}
	if err := s.access.Unblock(ctx, email, identity.UserFromContext(ctx)); err != nil {
		return nil, s.accessWriteError("unblocking "+email, err)
	}
	s.closeAccess("") // the port-forward authority lets them ask again
	s.logAdmin(ctx, "unblocked_user", email, "UnblockUser request processed")
	return &sescoutv1.UnblockUserResponse{}, nil
}

// ListBlockedUsers returns the blocked users by name.
func (s *HubAdminService) ListBlockedUsers(ctx context.Context, _ *sescoutv1.ListBlockedUsersRequest) (*sescoutv1.ListBlockedUsersResponse, error) {
	if !s.isAdmin(ctx) {
		return nil, errHubAdminRequired
	}
	if s.access == nil {
		return &sescoutv1.ListBlockedUsersResponse{}, nil
	}
	snapshot := s.access.Snapshot()
	if !snapshot.Loaded() {
		return nil, errSignInPolicyNotLoaded
	}
	// Not what this process still remembers of it, and after a restart that is
	// nothing: a short or an empty list would pass for the truth.
	switch err := snapshot.AccessErr(); {
	case errors.Is(err, visibility.ErrDocumentUnreadable):
		return nil, unreadableStatus(err)
	case err != nil:
		return nil, status.Errorf(codes.FailedPrecondition, "%v; blocked users may get back in until it is fixed in the Secret %s", err, visibility.SecretName)
	}
	response := &sescoutv1.ListBlockedUsersResponse{}
	for _, block := range snapshot.Blocks() {
		row := &sescoutv1.BlockedUser{Email: block.User, BlockedBy: block.By}
		if !block.At.IsZero() {
			row.BlockedAtUnix = block.At.Unix()
		}
		response.Users = append(response.Users, row)
	}
	return response, nil
}

// ListGlobalVariables returns this replica's settings.
func (s *HubAdminService) ListGlobalVariables(ctx context.Context, _ *sescoutv1.ListGlobalVariablesRequest) (*sescoutv1.ListGlobalVariablesResponse, error) {
	if !s.isAdmin(ctx) {
		return nil, errHubAdminRequired
	}
	if s.variables == nil {
		return &sescoutv1.ListGlobalVariablesResponse{}, nil
	}
	return s.variables, nil
}

// logAdmin records an admin's user-management action and who did it.
func (s *HubAdminService) logAdmin(ctx context.Context, field, email, message string) {
	if s.log == nil {
		return
	}
	s.log.TypedWithFields(logpkg.LogTypeGRPC, map[string]any{
		field:   email,
		"admin": identity.UserFromContext(ctx),
	}).Info(message)
}
