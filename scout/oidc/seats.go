// seats.go is the hub's one ledger of seats, kept in the
// SessionRegistry on the leader. A person holds one seat, whatever they use:
//
//   - the UI: a GetSession within the session TTL;
//   - port-forward: a lease of the port-forward authority;
//   - kubectl: a live lease used lately — from the token cache (SetKubectlUse),
//     and for one session TTL after a token was issued or a lease renewed here,
//     which the cache does not show as use.
//
// One rule admits everyone: new access — a sign-in to the UI, a port-forward, a
// kubectl token or any renewal of a kubectl lease — is given while the people
// holding a seat, this one included, are not more than the limit. A UI session
// that is already running goes on over the limit, and nobody is thrown out.
//
// An administrator can free someone's seat (ReleaseSeat). That person's access
// is closed and nothing gives it back for ReleaseHold: their browser asks for
// the session every minute and would take the seat again at once. It is not a
// block: it is not listed and ends by itself. Holds and blocks are records of
// the policy document every process of the hub reads (access.go), and the
// stream gate asks AccessRefusal on every call of every replica, so a client
// that never asks for the session is kept out too.
//
// The rest lives in the leader's memory, but for kubectl's use: after a leader
// change the UI seats are taken again as the browsers ask, so people over the
// limit do not get back in. Only the leader applies the seat rule; other
// replicas serve whoever is not kept out.
package oidc

import (
	"slices"
	"sort"
	"strings"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/visibility"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// ReleaseHold is how long a person whose seat an administrator freed is kept
// out.
const ReleaseHold = 5 * time.Minute

// maxAdmissions bounds what is kept of one person's kubectl admissions: more than requests
// that can run at once, and the latest is what holds the seat.
const maxAdmissions = 32

// Seat is one person holding a seat and what holds it.
type Seat struct {
	User                     string
	UI, PortForward, Kubectl bool
	// LastSeen is the latest sign of the person in the UI or kubectl; zero when
	// only a port-forward holds the seat.
	LastSeen time.Time
}

// SetKubectlUse gives the ledger the people whose kubectl holds a seat now, with
// the time of the last use. use is called outside the registry's lock, on every
// decision, and must not block. Call before the server serves.
func (r *SessionRegistry) SetKubectlUse(use func(now time.Time) map[string]time.Time) {
	if r == nil {
		return
	}
	r.policyMu.Lock()
	r.kubectlUse = use
	r.policyMu.Unlock()
}

func normalizeUser(user string) string { return strings.ToLower(strings.TrimSpace(user)) }

// kubectlSeats reads the kubectl use. Called before r.mu is taken.
func (r *SessionRegistry) kubectlSeats(now time.Time) map[string]time.Time {
	r.policyMu.RLock()
	use := r.kubectlUse
	r.policyMu.RUnlock()
	if use == nil {
		return nil
	}
	seats := map[string]time.Time{}
	for user, at := range use(now) {
		user = normalizeUser(user)
		if user != "" && !at.Before(seats[user]) {
			seats[user] = at
		}
	}
	return seats
}

// seatsLocked is who holds a seat at now. The caller holds r.mu; policy is the
// snapshot it read under it.
func (r *SessionRegistry) seatsLocked(policy *visibility.Snapshot, ttl time.Duration, now time.Time, kubectl map[string]time.Time) map[string]*Seat {
	seats := map[string]*Seat{}
	seat := func(user string, seen time.Time) *Seat {
		entry := seats[user]
		if entry == nil {
			entry = &Seat{User: user}
			seats[user] = entry
		}
		if seen.After(entry.LastSeen) {
			entry.LastSeen = seen
		}
		return entry
	}
	cutoff := now.Add(-ttl)
	for user, seen := range r.sessions {
		if seen.After(cutoff) {
			seat(user, seen).UI = true
		}
	}
	for _, owner := range r.portForwardSeats {
		seat(owner, time.Time{}).PortForward = true
	}
	for user, admissions := range r.kubectlAdmitted {
		if at := admissions[len(admissions)-1]; at.After(cutoff) {
			seat(user, at).Kubectl = true
		}
	}
	for user, at := range kubectl {
		// Use from before a block or a freed seat does not hold one: the
		// kube-proxy refuses the user, the lease is being reset, and the cache
		// follows.
		if !policy.Blocked(user) && policy.Hold(user, now) == 0 {
			seat(user, at).Kubectl = true
		}
	}
	for user := range r.releasing {
		seat(user, time.Time{})
	}
	return seats
}

// seatRule is the one rule: nil when user may get new access now. seats and
// policy are what the caller read under r.mu, which it still holds.
func seatRule(policy *visibility.Snapshot, user string, seats map[string]*Seat, maxSeats int, now time.Time) error {
	if policy.Blocked(user) {
		return ErrUserBlocked
	}
	if hold := policy.Hold(user, now); hold > 0 {
		return &SeatError{Occupied: len(seats), Limit: maxSeats, Hold: hold}
	}
	taken := len(seats)
	if seats[user] == nil {
		taken++
	}
	if maxSeats > 0 && taken > maxSeats {
		return &SeatError{Occupied: len(seats), Limit: maxSeats}
	}
	return nil
}

// TouchOrRegisterWithSeatLimit atomically keeps user's running UI session or
// admits a new one by the seat rule. A refused user (*SeatError, or
// ErrUserBlocked) is never inserted, so callers need no rollback. known reports
// a session that was already running.
func (r *SessionRegistry) TouchOrRegisterWithSeatLimit(user string, ttl time.Duration, maxSeats int) (known bool, occupants int, err error) {
	if r == nil || user == "" {
		return false, 0, nil
	}
	user = normalizeUser(user)
	now := time.Now()
	kubectl := r.kubectlSeats(now)
	r.mu.Lock()
	defer r.mu.Unlock()
	policy := r.policy()
	if !policy.Blocked(user) && policy.Hold(user, now) == 0 {
		if known = r.sessions[user].After(now.Add(-ttl)); known {
			r.sessions[user] = now
		}
	}
	seats := r.seatsLocked(policy, ttl, now, kubectl)
	if known {
		return true, len(seats), nil
	}
	if err := seatRule(policy, user, seats, maxSeats, now); err != nil {
		return false, len(seats), err
	}
	r.sessions[user] = now
	if seats[user] == nil {
		return false, len(seats) + 1, nil
	}
	return false, len(seats), nil
}

// ReservePortForwardSeat atomically gives one lease of the port-forward
// authority a seat by the seat rule. A lease reserved before keeps its seat.
func (r *SessionRegistry) ReservePortForwardSeat(leaseID, owner string, ttl time.Duration, maxSeats int) bool {
	if r == nil || leaseID == "" || owner == "" {
		return false
	}
	owner = normalizeUser(owner)
	now := time.Now()
	kubectl := r.kubectlSeats(now)
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, exists := r.portForwardSeats[leaseID]; exists {
		return existing == owner
	}
	policy := r.policy()
	if seatRule(policy, owner, r.seatsLocked(policy, ttl, now, kubectl), maxSeats, now) != nil {
		return false
	}
	r.portForwardSeats[leaseID] = owner
	return true
}

// ReleasePortForwardSeat removes one exact authority lease occupancy.
func (r *SessionRegistry) ReleasePortForwardSeat(leaseID string) {
	if r == nil || leaseID == "" {
		return
	}
	r.mu.Lock()
	delete(r.portForwardSeats, leaseID)
	r.mu.Unlock()
}

// Seats lists who holds a seat now, by name.
func (r *SessionRegistry) Seats(ttl time.Duration) []Seat {
	if r == nil {
		return nil
	}
	now := time.Now()
	kubectl := r.kubectlSeats(now)
	r.mu.RLock()
	seats := r.seatsLocked(r.policy(), ttl, now, kubectl)
	r.mu.RUnlock()
	list := make([]Seat, 0, len(seats))
	for _, seat := range seats {
		list = append(list, *seat)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].User < list[j].User })
	return list
}

// CountDistinctUsers is how many people hold a seat now.
func (r *SessionRegistry) CountDistinctUsers(ttl time.Duration) int { return len(r.Seats(ttl)) }

// ListActiveUsers names the people holding a seat now.
func (r *SessionRegistry) ListActiveUsers(ttl time.Duration) []string {
	if r == nil {
		return nil
	}
	seats := r.Seats(ttl)
	users := make([]string, 0, len(seats))
	for _, seat := range seats {
		users = append(users, seat.User)
	}
	return users
}

// cleanupSeats forgets the kubectl admissions that have run out.
func (r *SessionRegistry) cleanupSeats(now time.Time, ttl time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for user, admissions := range r.kubectlAdmitted {
		if !admissions[len(admissions)-1].After(now.Add(-ttl)) {
			delete(r.kubectlAdmitted, user)
		}
	}
}

// SeatRule is the ledger as the parts of the hub outside GetSession use it:
// kubectl access and the administrator's seat list. The zero value allows
// everything (a registry-less test).
type SeatRule struct {
	registry *SessionRegistry
	limit    func() int
}

// SeatRule returns the ledger under limit, the seats allowed now (0 =
// unlimited).
func (r *SessionRegistry) SeatRule(limit func() int) SeatRule {
	return SeatRule{registry: r, limit: limit}
}

// SetKubectlUse is SessionRegistry's.
func (s SeatRule) SetKubectlUse(use func(now time.Time) map[string]time.Time) {
	s.registry.SetKubectlUse(use)
}

func (s SeatRule) ttl() time.Duration { return s.registry.oidcCfg.SessionTTL }

// Limit is how many seats are allowed now; 0 = unlimited.
func (s SeatRule) Limit() int {
	if s.limit == nil {
		return 0
	}
	return s.limit()
}

// Seats lists who holds a seat now.
func (s SeatRule) Seats() []Seat {
	if s.registry == nil {
		return nil
	}
	return s.registry.Seats(s.ttl())
}

// MayRenew returns nil when user's kubectl lease may be written now, by whoever
// asks: a sign-in, kubectl's use, an administrator or a UserGroups object. It
// takes no seat.
func (s SeatRule) MayRenew(user string) error {
	_, err := s.kubectl(user, false)
	return err
}

// AdmitKubectl gives user a seat for a kubectl token being issued or a lease
// renewed at their own request, before the use shows it. undo takes the seat
// back when nothing was issued; it is never nil.
func (s SeatRule) AdmitKubectl(user string) (undo func(), err error) { return s.kubectl(user, true) }

func (s SeatRule) kubectl(user string, admit bool) (undo func(), err error) {
	undo = func() {}
	r := s.registry
	if r == nil {
		return undo, nil
	}
	user = normalizeUser(user)
	maxSeats, now := s.Limit(), time.Now()
	inUse := r.kubectlSeats(now)
	r.mu.Lock()
	defer r.mu.Unlock()
	policy := r.policy()
	if err := seatRule(policy, user, r.seatsLocked(policy, s.ttl(), now, inUse), maxSeats, now); err != nil {
		return undo, err
	}
	if !admit {
		return undo, nil
	}
	// Each admission apart: requests of one person may run at the same time, and undoing one
	// must neither take the seat of another nor leave the seat of one undone before.
	admissions := append(r.kubectlAdmitted[user], now)
	if len(admissions) > maxAdmissions {
		admissions = admissions[1:]
	}
	r.kubectlAdmitted[user] = admissions
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		left := slices.Clone(r.kubectlAdmitted[user])
		if i := slices.Index(left, now); i >= 0 {
			left = slices.Delete(left, i, i+1)
		}
		if len(left) == 0 {
			delete(r.kubectlAdmitted, user)
			return
		}
		r.kubectlAdmitted[user] = left
	}, nil
}

// ReleaseSeat frees user's seat for admin, who works without one while there is
// none (GetSession's management). hold records in the policy document that user
// is kept out for ReleaseHold; it calls the Kubernetes API, so it runs outside
// the registry's lock, and until it returned user's seat stays taken in the
// ledger. Then, in one step under the lock, user's UI and port-forward seats go
// and admin takes a seat if that makes room for one — nobody gets in between;
// seated reports it. When hold fails nothing changes and its error is returned.
// Closing what user has open, and ending the kubectl lease, is the caller's.
func (s SeatRule) ReleaseSeat(user, admin string, hold func() error) (seated bool, err error) {
	r := s.registry
	if r == nil {
		return false, hold()
	}
	user, admin = normalizeUser(user), normalizeUser(admin)
	done := r.keepWhileReleasing(user, s.ttl())
	if err := hold(); err != nil {
		r.mu.Lock()
		done()
		r.mu.Unlock()
		return false, err
	}
	maxSeats, now := s.Limit(), time.Now()
	kubectl := r.kubectlSeats(now)

	r.mu.Lock()
	defer r.mu.Unlock()
	done()
	delete(r.sessions, user)
	for id, owner := range r.portForwardSeats {
		if owner == user {
			delete(r.portForwardSeats, id)
		}
	}
	delete(r.kubectlAdmitted, user)
	policy := r.policy()
	seats := r.seatsLocked(policy, s.ttl(), now, kubectl)
	if held := seats[admin]; held != nil && held.UI {
		seated = true
	} else if seatRule(policy, admin, seats, maxSeats, now) == nil {
		r.sessions[admin] = now
		seated = true
	}
	if r.log != nil {
		r.log.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
			"user": user, "admin": admin, "hold": ReleaseHold.String(),
		}).Info("Seat freed by admin")
	}
	return seated, nil
}

// keepWhileReleasing keeps user's seat, if they hold one, taken until done is
// called under r.mu: the hold acts as soon as it is published, on this replica
// too (DropKeptOut), and whoever asked for a seat between that and the exchange
// would get it instead of the administrator.
func (r *SessionRegistry) keepWhileReleasing(user string, ttl time.Duration) (done func()) {
	now := time.Now()
	kubectl := r.kubectlSeats(now)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seatsLocked(r.policy(), ttl, now, kubectl)[user] == nil {
		return func() {}
	}
	r.releasing[user]++
	return func() {
		if r.releasing[user]--; r.releasing[user] <= 0 {
			delete(r.releasing, user)
		}
	}
}
