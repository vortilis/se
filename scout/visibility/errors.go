// errors.go holds the sentinels of the cluster visibility package.
//
// Callers map them to gRPC statuses in their own layer: ErrVisibilityNotLoaded
// → Unavailable (k8sstatus), ErrRevisionMismatch → Aborted,
// ErrDocumentUnreadable → FailedPrecondition, ErrInvalidPolicy →
// InvalidArgument, ErrDocumentTooLarge → ResourceExhausted. The package itself
// never builds a gRPC status and depends only on clusteraccess.
//
// The two refusals are the core's neutral sentinels (clusteraccess),
// the same values, so errors.Is holds across both names.
package visibility

import (
	"errors"

	"vortilis.com/vorpilot/internal/clusteraccess"
)

var (
	// ErrVisibilityNotLoaded is clusteraccess.ErrVisibilityNotLoaded: the
	// policy Secret has not been read yet (or could not be read since
	// start-up).
	ErrVisibilityNotLoaded = clusteraccess.ErrVisibilityNotLoaded

	// ErrNotVisible is clusteraccess.ErrNotVisible: this identity may not see
	// the cluster; callers translate it into their own not-found.
	ErrNotVisible = clusteraccess.ErrNotVisible

	// ErrRevisionMismatch is the compare-and-swap failure of a write: the
	// expected revision differs from the stored one, or the write lost a race
	// (Update Conflict, Create AlreadyExists, Secret deleted under the Update).
	ErrRevisionMismatch = errors.New("visibility policy revision mismatch")

	// ErrDocumentUnreadable is returned by writes when the stored document does
	// not parse or carries an unknown schemaVersion: rewriting it would drop
	// content a newer replica (or an operator) put there. Recovery is fixing
	// the document; deleting the Secret drops everything in it, who is blocked
	// too (access.go).
	ErrDocumentUnreadable = errors.New("visibility policy document is unreadable")

	// ErrInvalidPolicy is a write of an entry that the decision rules would
	// treat as invalid (unknown provider or mode, bad groups, agent provider on
	// a key that is not agent-shaped, empty cluster id).
	ErrInvalidPolicy = errors.New("invalid visibility policy")

	// ErrDocumentTooLarge is a write whose encoded document exceeds
	// MaxDocumentBytes.
	ErrDocumentTooLarge = errors.New("visibility policy document too large")
)
