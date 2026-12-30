// lease_renewal.go is how a user's kubectl lease is renewed,
// the "leaseRenewal" field of the kubectl section:
//
//	"leaseRenewal":{"default":"sign-in","users":{"alice@example.com":"kubectl-use"}}
//
// "sign-in": only a sign-in renews the lease, with fresh groups. "kubectl-use"
// (trust within the company): kubectl used lately renews a live lease with the
// groups it has (kubeaccess.LeaseKeeper, on the leader). The default applies to
// every user without an entry; entries are an admin's choice for one user and
// stay when the user's tokens go. Users are keyed by the name Scout knows them by (the
// token's user), compared without case.
//
// The field is written only when it says more than "sign-in for everyone": a
// replica of an older build refuses unknown fields and would turn kubectl off.
package visibility

import (
	"fmt"
	"strings"
)

// RenewalMode is how a lease is renewed.
type RenewalMode string

// Renewal modes.
const (
	RenewalSignIn     RenewalMode = "sign-in"
	RenewalKubectlUse RenewalMode = "kubectl-use"
)

// Bounds of the per-user entries.
const (
	MaxLeaseRenewalUsers = 10000
	maxRenewalUserLength = 320
)

// LeaseRenewal is the default mode and the per-user ones.
type LeaseRenewal struct {
	// Default is the mode of a user without an entry; empty is sign-in.
	Default RenewalMode
	// Users maps a normalized user name (NormalizeRenewalUser) to its mode.
	Users map[string]RenewalMode
}

// NormalizeRenewalUser is the key of a user name: trimmed, lower case.
func NormalizeRenewalUser(user string) string {
	return strings.ToLower(strings.TrimSpace(user))
}

// ModeFor is user's mode: its entry, else the default.
func (r LeaseRenewal) ModeFor(user string) RenewalMode {
	if mode, ok := r.Users[NormalizeRenewalUser(user)]; ok {
		return mode
	}
	if r.Default == "" {
		return RenewalSignIn
	}
	return r.Default
}

// RenewsOnKubectlUse reports whether kubectl use renews user's lease.
func (s KubectlSettings) RenewsOnKubectlUse(user string) bool {
	return s.LeaseRenewal.ModeFor(user) == RenewalKubectlUse
}

// isDefault reports the "sign-in for everyone" value, which is not written.
func (r LeaseRenewal) isDefault() bool {
	return (r.Default == "" || r.Default == RenewalSignIn) && len(r.Users) == 0
}

func validRenewalMode(mode RenewalMode) bool {
	return mode == RenewalSignIn || mode == RenewalKubectlUse
}

func (r LeaseRenewal) validate() error {
	if r.Default != "" && !validRenewalMode(r.Default) {
		return fmt.Errorf("%w: leaseRenewal default %q is neither %q nor %q", ErrInvalidKubectlPolicy, r.Default, RenewalSignIn, RenewalKubectlUse)
	}
	if len(r.Users) > MaxLeaseRenewalUsers {
		return fmt.Errorf("%w: leaseRenewal names more than %d users", ErrInvalidKubectlPolicy, MaxLeaseRenewalUsers)
	}
	for user, mode := range r.Users {
		if user == "" || len(user) > maxRenewalUserLength || user != NormalizeRenewalUser(user) {
			return fmt.Errorf("%w: leaseRenewal user %q must be a trimmed lower-case name of at most %d characters", ErrInvalidKubectlPolicy, user, maxRenewalUserLength)
		}
		if !validRenewalMode(mode) {
			return fmt.Errorf("%w: leaseRenewal mode %q of %q is neither %q nor %q", ErrInvalidKubectlPolicy, mode, user, RenewalSignIn, RenewalKubectlUse)
		}
	}
	return nil
}

// wireLeaseRenewal is the stored form.
type wireLeaseRenewal struct {
	Default RenewalMode            `json:"default,omitempty"`
	Users   map[string]RenewalMode `json:"users,omitempty"`
}

func leaseRenewalToWire(r LeaseRenewal) *wireLeaseRenewal {
	if r.isDefault() {
		return nil
	}
	wire := &wireLeaseRenewal{Default: r.Default, Users: make(map[string]RenewalMode, len(r.Users))}
	for user, mode := range r.Users {
		wire.Users[user] = mode
	}
	return wire
}

func leaseRenewalFromWire(wire *wireLeaseRenewal) LeaseRenewal {
	if wire == nil {
		return LeaseRenewal{Default: RenewalSignIn, Users: map[string]RenewalMode{}}
	}
	out := LeaseRenewal{Default: wire.Default, Users: make(map[string]RenewalMode, len(wire.Users))}
	if out.Default == "" {
		out.Default = RenewalSignIn
	}
	for user, mode := range wire.Users {
		out.Users[user] = mode
	}
	return out
}
