// hub_admin_seats.go is HubAdminService's management of seats:
// who holds one and with what, and freeing one. It works for
// an administrator without a seat too (GetSession's management): that is how
// they get one when every seat is taken.
//
// Freeing a seat ends everything it stands for — the UI's streams, port-forwards
// and the kubectl lease. First the hold is written into the policy document,
// which keeps the person out of every process of the hub, kubectl included,
// and with it the ledger gives the seat away
// (oidc.SeatRule.ReleaseSeat); then what they have open is closed and the lease
// ended. When the lease cannot be ended the seat is free all the same and the
// administrator is told to try again: after the hold kubectl would work once
// more and take a seat.
package rpc

import (
	"context"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/identity"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// HubSeats is the hub's ledger of seats (oidc.SeatRule).
type HubSeats interface {
	Limit() int
	Seats() []oidc.Seat
	ReleaseSeat(user, admin string, hold func() error) (seated bool, err error)
}

// KubectlLeases ends a user's kubectl lease (*kubeaccess.Writer).
type KubectlLeases interface {
	ResetLease(ctx context.Context, user string) error
}

// SetSeats installs the ledger; without one the seat methods answer
// FailedPrecondition. Call before the server serves.
func (s *HubAdminService) SetSeats(seats HubSeats) { s.seats = seats }

// SetKubectlLeases installs kubectl access's leases, nil (none) with kubectl
// access off. Call before the server serves.
func (s *HubAdminService) SetKubectlLeases(leases KubectlLeases) { s.kubectl = leases }

var errNoSeats = status.Error(codes.FailedPrecondition, "this hub keeps no seats")

// ListSeats returns who holds a seat now, and whose was freed and who cannot
// take one again yet.
func (s *HubAdminService) ListSeats(ctx context.Context, _ *sescoutv1.ListSeatsRequest) (*sescoutv1.ListSeatsResponse, error) {
	if !s.isAdmin(ctx) {
		return nil, errHubAdminRequired
	}
	if s.seats == nil {
		return nil, errNoSeats
	}
	response := &sescoutv1.ListSeatsResponse{MaxSeats: int32(s.seats.Limit())}
	for _, seat := range s.seats.Seats() {
		row := &sescoutv1.Seat{Email: seat.User, Ui: seat.UI, PortForward: seat.PortForward, Kubectl: seat.Kubectl}
		if !seat.LastSeen.IsZero() {
			row.LastSeenUnix = seat.LastSeen.Unix()
		}
		response.Seats = append(response.Seats, row)
	}
	if s.access != nil {
		snapshot := s.access.Snapshot()
		for _, release := range snapshot.Releases(time.Now()) {
			// Blocked meanwhile: the end of the hold is not when they come back.
			if snapshot.Blocked(release.User) {
				continue
			}
			response.Held = append(response.Held, &sescoutv1.HeldUser{Email: release.User, UntilUnix: release.Until.Unix(), FreedBy: release.By})
		}
	}
	return response, nil
}

// ReleaseSeat frees one person's seat, for the caller first if they have none.
func (s *HubAdminService) ReleaseSeat(ctx context.Context, req *sescoutv1.ReleaseSeatRequest) (*sescoutv1.ReleaseSeatResponse, error) {
	if !s.isAdmin(ctx) {
		return nil, errHubAdminRequired
	}
	if s.seats == nil {
		return nil, errNoSeats
	}
	if s.access == nil {
		return nil, errNoAccessPolicy
	}
	email, admin := normalizeEmail(req.GetEmail()), normalizeEmail(identity.UserFromContext(ctx))
	switch email {
	case "":
		return nil, status.Error(codes.InvalidArgument, "email is required")
	case admin:
		return nil, status.Error(codes.InvalidArgument, "this is your own seat: sign out to free it")
	}
	seated, err := s.seats.ReleaseSeat(email, admin, func() error {
		return s.access.Release(ctx, email, admin, time.Now().Add(oidc.ReleaseHold))
	})
	if err != nil {
		return nil, s.accessWriteError("freeing the seat of "+email, err)
	}
	s.closeAccess(email)
	s.logAdmin(ctx, "released_user", email, "ReleaseSeat request processed")
	if s.endKubectl(ctx, email) != nil {
		return nil, status.Error(codes.Unavailable, "the seat is free, but ending the user's kubectl lease failed; free it again to retry")
	}
	return &sescoutv1.ReleaseSeatResponse{CallerHasSeat: seated}, nil
}

// endKubectl ends email's kubectl lease; nothing to do with kubectl access off.
func (s *HubAdminService) endKubectl(ctx context.Context, email string) error {
	if s.kubectl == nil {
		return nil
	}
	err := s.kubectl.ResetLease(ctx, email)
	if err != nil && s.log != nil {
		s.log.TypedErrorf(logpkg.LogTypeAuth, "kubectl access: ending the lease of %s failed: %v", email, err)
	}
	return err
}

// normalizeEmail is a user name as the guard gives it.
func normalizeEmail(email string) string { return strings.ToLower(strings.TrimSpace(email)) }
