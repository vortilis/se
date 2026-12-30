// contracts.go holds the control plane's own interfaces: the
// complete authority client with the policy feed and reconcile, and the
// finalizer and snapshot sides the consumer drives. The data-plane half —
// the fail-closed policy check, the lease calls and the errors — is the remote
// port-forward data plane's (remotepf, contract.go); the finalize reasons
// are the session manager's. remotepf.Manager satisfies the interfaces here
// without naming them.
package pfauthority

import (
	"context"

	"vortilis.com/vorpilot/internal/core/session"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
)

// AuthorityClient owns admission leases and the ordered policy feed. It is the
// data plane's remotepf.PortForwardAuthority plus what only the consumer calls.
// Every allowed reconcile decision makes the returned lease authoritative;
// idempotent retries may return the caller's already-current lease ID.
type AuthorityClient interface {
	remotepf.PortForwardAuthority
	ReconcilePortForwards(context.Context, *controlv1.ReconcilePortForwardsRequest) (*controlv1.ReconcilePortForwardsResponse, error)
	Subscribe(context.Context, *controlv1.WatchPortForwardPolicyRequest) (PolicySubscription, error)
}

// PolicySubscription has exactly one event consumer. Events is bounded by the
// configured policy queue. Unsubscribe is idempotent, cancels the stream, and
// causes Events to close after the receive owner exits.
type PolicySubscription interface {
	Events() <-chan *controlv1.WatchPortForwardPolicyResponse
	Unsubscribe()
}

// SessionFinalizer is the manager-owned terminal and shutdown contract.
// Finalize atomically rejects new Attach/OPEN work, detaches the registry entry,
// cancels owned contexts, and closes queues/tunnels without blocking on base
// gRPC I/O. Shutdown stops admission, finalizes every session, and waits only
// until ctx expires; no session goroutine may outlive a successful return.
type SessionFinalizer interface {
	Finalize(sessionID string, reason session.FinalizeReason) session.FinalizeResult
	Shutdown(context.Context) error
}

// ActiveSessionSnapshot provides a copy safe for authority reconcile/touch;
// callers cannot mutate manager-owned session records through the result.
type ActiveSessionSnapshot interface {
	SnapshotActivePortForwards() []controlv1.ActivePortForward
}

// The remote session manager is the consumer's view of the data plane.
var (
	_ SessionFinalizer      = (*remotepf.Manager)(nil)
	_ ActiveSessionSnapshot = (*remotepf.Manager)(nil)
	_ ReconcileObserver     = (*remotepf.Manager)(nil)
)
