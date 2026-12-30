// access.go is whom an administrator keeps out, as this process sees it:
// blocked users, and users whose seat was freed a moment ago. Both are records
// of the policy document (visibility/access.go), which every process of the hub
// watches, so nothing here is this replica's own: the registry only reads the
// current snapshot.
//
// The two differ for administrators. A blocked one is refused like anyone. One
// whose own seat was freed keeps working in the UI without it, as they manage
// without one — to kubectl and port-forward the hold applies all the same.
package oidc

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
)

// ErrUserBlocked refuses a user an administrator blocked. The web UI knows the
// refusal by this text, whole.
var ErrUserBlocked = errors.New("blocked by admin")

// errAccessNotLoaded answers before the policy was read once: a blocked user
// must not slip in while a process starts. The process opens its port only
// after that read (hub's Start), unless the Kubernetes API does not answer.
var errAccessNotLoaded = status.Error(codes.Unavailable, "the hub is not ready yet; try again")

// SeatError refuses access for want of a seat. Its text is for the person
// refused; the web UI knows it by "no available seats".
type SeatError struct {
	// Occupied and Limit are the seats taken and allowed.
	Occupied, Limit int
	// Hold is how long a person whose seat was freed is still kept out; zero
	// when the seats are all taken.
	Hold time.Duration
}

func (e *SeatError) Error() string {
	if e.Hold > 0 {
		return fmt.Sprintf("no available seats: an administrator freed yours; try again in %d min", int((e.Hold+time.Minute-1)/time.Minute))
	}
	return fmt.Sprintf("no available seats (%d/%d active); ask an administrator to free one", e.Occupied, e.Limit)
}

// AccessSource is the policy store (*visibility.Store).
type AccessSource interface {
	Snapshot() *visibility.Snapshot
}

// SetAccessSource installs the policy; without one (a Scout outside a cluster)
// nobody is kept out. Never a typed nil. Call before the server serves.
func (r *SessionRegistry) SetAccessSource(source AccessSource) {
	if r != nil {
		r.access = source
	}
}

// policy is the current snapshot; nil without a source, and a nil snapshot
// keeps nobody out.
func (r *SessionRegistry) policy() *visibility.Snapshot {
	if r == nil || r.access == nil {
		return nil
	}
	return r.access.Snapshot()
}

// IsBlocked reports whether an administrator blocked user.
func (r *SessionRegistry) IsBlocked(user string) bool { return r.policy().Blocked(user) }

// KeptOut is why snapshot keeps user out at now, as the status they get; nil
// when it does not. An administrator is not kept out by a hold.
func KeptOut(snapshot *visibility.Snapshot, user string, admin bool, now time.Time) error {
	if snapshot.Blocked(user) {
		return status.Error(codes.PermissionDenied, ErrUserBlocked.Error())
	}
	if hold := snapshot.Hold(user, now); hold > 0 && !admin {
		return status.Error(codes.ResourceExhausted, (&SeatError{Hold: hold}).Error())
	}
	return nil
}

// AccessRefusal is why the caller of ctx may not use the hub now, as the status
// the client gets (KeptOut). nil lets the call through.
func (r *SessionRegistry) AccessRefusal(ctx context.Context) error {
	user := identity.UserFromContext(ctx)
	if r == nil || r.access == nil || user == "" {
		return nil
	}
	snapshot := r.policy()
	if !snapshot.Loaded() {
		return errAccessNotLoaded
	}
	return KeptOut(snapshot, user, r.oidcCfg.IsAdmin(ctx), time.Now())
}

// DropKeptOut takes the UI sessions and kubectl admissions of the people the
// current policy keeps out from the ledger: they would count as holding a seat
// until the session TTL. Their port-forward leases are the authority's
// (NotifyBlockChange, NotifySeatRelease).
func (r *SessionRegistry) DropKeptOut() {
	if r == nil {
		return
	}
	snapshot, now := r.policy(), time.Now()
	out := func(user string) bool { return snapshot.Blocked(user) || snapshot.Hold(user, now) > 0 }
	r.mu.Lock()
	defer r.mu.Unlock()
	maps.DeleteFunc(r.sessions, func(user string, _ time.Time) bool { return out(user) })
	maps.DeleteFunc(r.kubectlAdmitted, func(user string, _ []time.Time) bool { return out(user) })
}
