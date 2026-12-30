// Package pfauthority implements hub port-forward's control plane in VorPilot
// Server: the private leader-owned port-forward policy, occupancy authority and
// its TLS listener, the TLS client, and the fail-closed consumer cache. The data
// plane it governs is remotepf's (the sessions and the attached stream), served
// by remoteportforward; hub/portforward.go wires them together.
package pfauthority

import (
	"strings"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/oidc"
)

// Entitlement is the license view port-forward authority needs: the
// Server license (hub/license.go), read here only through this interface. nil = no
// license: port-forward is not allowed and nothing changes.
type Entitlement interface {
	// PortForwardAllowed reports whether the license in force grants hub
	// port-forward.
	PortForwardAllowed() bool
	// Blocked reports whether the whole deployment is blocked now.
	Blocked() bool
	// MaxUsers is the OIDC seat limit shared with browser sessions; 0 = unlimited.
	MaxUsers() int
	// OnChange registers fn for every effective license state change.
	OnChange(fn func())
}

// PolicySource is the authoritative deployment, user, and seat-policy view.
// Change callbacks are process-lifetime registrations made during app wiring.
type PolicySource interface {
	DeploymentAllowed() bool
	MaxUsers() int
	ActiveUsers() []string
	OwnerBlocked(normalizedOwner string) bool
	OnDeploymentChange(func())
	OnOwnerChange(func(normalizedOwner string, blocked bool))
}

// seatPolicySource is implemented by the production runtime policy so browser
// and PF occupancy share one atomic registry decision. Keeping it separate
// preserves lightweight policy fakes that do not model OIDC seat storage.
type seatPolicySource interface {
	ReservePortForwardSeat(leaseID, normalizedOwner string, maxUsers int) bool
	ReleasePortForwardSeat(leaseID string)
}

type revokePolicySource interface {
	OnOwnerRevoke(func(normalizedOwner string))
}

type releasePolicySource interface {
	OnSeatRelease(func(normalizedOwner string))
}

// NewService looks for the optional parts by a type assertion: without these
// lines a method lost here would silently stop ending leases.
var (
	_ seatPolicySource    = (*RuntimePolicy)(nil)
	_ revokePolicySource  = (*RuntimePolicy)(nil)
	_ releasePolicySource = (*RuntimePolicy)(nil)
)

// RuntimePolicy adapts the license entitlement and OIDC registry into the
// narrow authority policy surface.
type RuntimePolicy struct {
	entitlement Entitlement
	registry    *oidc.SessionRegistry
	sessionTTL  time.Duration
}

// NewRuntimePolicy constructs a read-only adapter. The registry and the
// entitlement remain the owners of their underlying state and callback
// lifetimes.
func NewRuntimePolicy(entitlement Entitlement, registry *oidc.SessionRegistry, sessionTTL time.Duration) *RuntimePolicy {
	return &RuntimePolicy{entitlement: entitlement, registry: registry, sessionTTL: sessionTTL}
}

// DeploymentAllowed reports both deployment entitlement and the license port-forward
// needs (PortForwardAllowed). On the hub the deployment block alone refuses the
// same calls; scout-pf asks both.
func (p *RuntimePolicy) DeploymentAllowed() bool {
	if p == nil || p.entitlement == nil || p.entitlement.Blocked() {
		return false
	}
	return p.entitlement.PortForwardAllowed()
}

// MaxUsers returns zero for an unlimited active entitlement.
func (p *RuntimePolicy) MaxUsers() int {
	if p == nil || p.entitlement == nil {
		return 0
	}
	return p.entitlement.MaxUsers()
}

// ActiveUsers returns normalized current browser/OIDC seat occupants.
func (p *RuntimePolicy) ActiveUsers() []string {
	if p == nil || p.registry == nil {
		return nil
	}
	users := p.registry.ListActiveUsers(p.sessionTTL)
	for i := range users {
		users[i] = normalizeOwner(users[i])
	}
	return users
}

// OwnerBlocked reads the blocks of the policy document as this process has
// them (visibility/access.go).
func (p *RuntimePolicy) OwnerBlocked(owner string) bool {
	return p != nil && p.registry != nil && p.registry.IsBlocked(normalizeOwner(owner))
}

// OnDeploymentChange observes effective entitlement transitions.
func (p *RuntimePolicy) OnDeploymentChange(cb func()) {
	if p == nil || p.entitlement == nil || cb == nil {
		return
	}
	p.entitlement.OnChange(cb)
}

// OnOwnerChange observes blocks being set and lifted while this process leads.
func (p *RuntimePolicy) OnOwnerChange(cb func(string, bool)) {
	if p == nil || p.registry == nil || cb == nil {
		return
	}
	p.registry.OnBlockChange(cb)
}

// OnOwnerRevoke observes confirmed inactive-token introspection separately
// from persistent admin block changes.
func (p *RuntimePolicy) OnOwnerRevoke(cb func(string)) {
	if p == nil || p.registry == nil || cb == nil {
		return
	}
	p.registry.OnOwnerRevoke(cb)
}

// OnSeatRelease observes seats being freed while this process leads.
func (p *RuntimePolicy) OnSeatRelease(cb func(string)) {
	if p == nil || p.registry == nil || cb == nil {
		return
	}
	p.registry.OnSeatRelease(cb)
}

// ReservePortForwardSeat shares the registry's atomic occupant ledger with
// browser GetSession admission.
func (p *RuntimePolicy) ReservePortForwardSeat(leaseID, owner string, maxUsers int) bool {
	if p == nil || p.registry == nil {
		return maxUsers == 0
	}
	return p.registry.ReservePortForwardSeat(leaseID, normalizeOwner(owner), p.sessionTTL, maxUsers)
}

// ReleasePortForwardSeat removes one exact PF lease from the shared ledger.
func (p *RuntimePolicy) ReleasePortForwardSeat(leaseID string) {
	if p == nil || p.registry == nil {
		return
	}
	p.registry.ReleasePortForwardSeat(leaseID)
}

func normalizeOwner(owner string) string {
	return strings.ToLower(strings.TrimSpace(owner))
}
