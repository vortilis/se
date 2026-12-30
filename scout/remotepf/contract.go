// contract.go is the boundary between the remote port-forward data plane (this
// package and remoteportforward) and the hub's control plane — the authority
// client, the policy cache and the consumer (pfauthority). Only what
// the data plane calls lives here: the fail-closed policy check, the lease
// calls the manager and the service make, and the wire version. The control
// plane's own interfaces (the policy feed, reconcile, the finalizer and
// snapshot sides it drives) are pfauthority's; Manager satisfies them without
// naming them. The finalize reasons are one type, session.FinalizeReason: the
// core session manager's own, and remote port-forward's declared above them
// (finalize_reasons.go).
package remotepf

import (
	"context"
	"errors"

	scoutv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

const (
	// WireProtocol is the only AttachPortForward multiplex version Scout speaks:
	// wire v2, with a flow-control window per connection. Wire v1 helpers are
	// refused with UNSUPPORTED_VERSION.
	WireProtocol = scoutv1.PortForwardWireProtocol_PORT_FORWARD_WIRE_PROTOCOL_V2
)

var (
	// ErrAuthorityStale means no reconciled authority snapshot is fresh enough
	// to permit a new Create, Attach, or OPEN operation.
	ErrAuthorityStale = errors.New("port-forward authority state is stale")
	// ErrPolicyDenied means current deployment or owner policy denies the action.
	ErrPolicyDenied = errors.New("port-forward policy denied")
)

// NewOperation identifies a fail-closed operation checked against the policy
// cache. Existing connections follow disconnect-grace policy separately.
type NewOperation uint8

const (
	NewOperationCreate NewOperation = iota + 1
	NewOperationAdmittedCreate
	NewOperationAttach
	NewOperationOpen
)

// NewOperationCheck carries immutable, verified server-side facts. Owner must
// never be populated from untrusted helper metadata.
type NewOperationCheck struct {
	Operation       NewOperation
	SessionID       string
	NormalizedOwner string
	OwnerGeneration uint64
	AuthorityEpoch  string
}

// PolicyCache is the synchronous fail-closed view used by session handlers.
// CheckNew returns ErrAuthorityStale or ErrPolicyDenied when work cannot start.
// ValidateAndPublish retains the admitted owner's policy evidence while the
// validation callback runs without the cache lock, then serializes the final
// policy check with publication. The publish callback must not call back into
// the policy cache; it takes Manager's lock, which comes after the cache's.
type PolicyCache interface {
	CheckNew(context.Context, NewOperationCheck) error
	ValidateAndPublish(context.Context, NewOperationCheck, func() error, func() error) error
}

// PortForwardAuthority is the lease half of the authority the data plane
// calls: the service admits and rolls back, the manager revalidates, renews
// and releases. Setup rollback must call ReleasePortForward; TouchPortForwards
// is batch-oriented.
type PortForwardAuthority interface {
	AdmitPortForward(context.Context, *controlv1.AdmitPortForwardRequest) (*controlv1.AdmitPortForwardResponse, error)
	TouchPortForwards(context.Context, *controlv1.TouchPortForwardsRequest) (*controlv1.TouchPortForwardsResponse, error)
	ReleasePortForward(context.Context, *controlv1.ReleasePortForwardRequest) (*controlv1.ReleasePortForwardResponse, error)
}
