// session.go implements GetSession logic: reads identity from context,
// performs inline token introspection, computes admin status and groups hash.
// Called by HubSessionService (rpc/hub_session.go).
package oidc

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pbv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/groupshash"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/identity"
)

// HandleGetSession builds GetSessionResponse from context + config.
// Performs inline token introspection if registry is configured (fresh token from current request).
// Enforces seat limits when maxSeats > 0 and registry is non-nil
// (seats.go); an administrator without a seat gets a management session instead
// of a refusal.
// Without the guard's settings (cfg == nil) there is no session to answer:
// Internal, never an all-admin answer (a wiring bug must not make everyone an
// admin; Desktop and Server CE have no session service at all).
func HandleGetSession(ctx context.Context, cfg *oidcconfig.Config, registry *SessionRegistry, maxSeats int) (*pbv1.GetSessionResponse, error) {
	if cfg == nil {
		return nil, status.Error(codes.Internal, "session authority not configured")
	}

	// Inline introspection with fresh token from current request
	if registry != nil && registry.CheckAndCancel(ctx) {
		return nil, status.Error(codes.Unauthenticated, "session revoked")
	}

	// Extract identity once -- reused for the block check, seat enforcement, and response
	user := identity.UserFromContext(ctx)
	groups := identity.GroupsFromContext(ctx)
	isAdmin := cfg.IsAdmin(ctx)
	groupsHash := groupshash.Hash(groups)

	// Blocked users first: an administrator among them gets no management
	// session either.
	if registry != nil && user != "" && registry.IsBlocked(user) {
		return nil, status.Error(codes.PermissionDenied, ErrUserBlocked.Error())
	}

	// Seat enforcement
	var currentSeats int32
	var activeUsers []string
	management := false
	var seatHold *pbv1.SeatHold

	if registry != nil && user != "" {
		// Touch existing sessions or create lightweight entry for this user.
		// Ensures the user occupies a seat from their first GetSession call,
		// even before WatchResources registers a streaming session.
		known, distinct, err := registry.TouchOrRegisterWithSeatLimit(user, cfg.SessionTTL, maxSeats)
		switch {
		case errors.Is(err, ErrUserBlocked): // blocked since the check above
			return nil, status.Error(codes.PermissionDenied, ErrUserBlocked.Error())
		case err != nil && !isAdmin:
			Logins.WithLabelValues(LoginRefusedSeats).Inc()
			return nil, status.Error(codes.ResourceExhausted, err.Error())
		case err != nil:
			// An administrator is let in without a seat, to free one.
			// They take the first free one with a later call.
			management = true
			if release, held := registry.policy().Release(user, time.Now()); held {
				seatHold = &pbv1.SeatHold{UntilUnix: release.Until.Unix(), FreedBy: release.By}
			}
		case !known:
			Logins.WithLabelValues(LoginAdmitted).Inc()
		}

		// Populate seat info for response
		currentSeats = int32(distinct)
		if isAdmin {
			activeUsers = registry.ListActiveUsers(cfg.SessionTTL)
		}
	}

	return &pbv1.GetSessionResponse{
		User:             user,
		Groups:           groups,
		IsAdmin:          isAdmin,
		GroupsHash:       groupsHash,
		GroupsFromObject: GroupsFromObject(ctx),
		CurrentSeats:     currentSeats,
		MaxSeats:         int32(maxSeats),
		ActiveUsers:      activeUsers,
		Management:       management,
		SeatHold:         seatHold,
	}, nil
}
