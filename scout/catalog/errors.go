// errors.go defines the catalog sentinels and the single place that maps them
// to gRPC status codes, so every catalog-backed RPC reports the same code for
// the same condition.
package catalog

import (
	"context"
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"vortilis.com/vorpilot/internal/clusteraccess"
)

var (
	// ErrNotRunning: the catalog is not running in the current leadership epoch
	// (before the consumer started, after it stopped, or on a follower).
	ErrNotRunning = errors.New("cluster catalog is not running in this leadership epoch")
	// ErrEpochEnded terminates subscriptions when the epoch that served them ends.
	ErrEpochEnded = errors.New("cluster catalog leadership epoch ended")
	// ErrSubscriberOverflow terminates a subscription whose cluster-delta buffer
	// filled up: the subscriber must re-read ListClusters instead of silently
	// missing an event.
	ErrSubscriberOverflow = errors.New("cluster catalog subscriber fell behind")
	// ErrSubscriptionClosed is returned by Next after Close.
	ErrSubscriptionClosed = errors.New("cluster catalog subscription closed")
	// ErrNotFound: no member with that key is visible to the viewer. The text
	// is the core's for a discovery stream the visibility closure ends, so a
	// closed stream and a new request answer alike.
	ErrNotFound = errors.New("cluster not found")
	// ErrNotReady: an agent key (rc-*) was asked for by a session that may see
	// agent members, but the agent source has not delivered its first snapshot
	// in this epoch, so absence cannot be told from "not loaded yet".
	ErrNotReady = errors.New("cluster catalog has not loaded agent clusters yet")
	// ErrAlreadyRunning rejects a second concurrent Run.
	ErrAlreadyRunning = errors.New("cluster catalog is already running")
	// ErrInvalidEntry rejects an entry a source must never produce.
	ErrInvalidEntry = errors.New("invalid catalog entry")
	// ErrNotAgentRegistration: the registration is not provider=AGENT and never
	// enters the catalog.
	ErrNotAgentRegistration = errors.New("registration is not an agent registration")
)

// ToStatus maps a catalog error to the gRPC status the public RPCs return:
// not running / epoch ended / agent members not loaded yet / visibility
// policy not loaded → Unavailable (the client retries; the policy and
// the leader come back), overflow → ResourceExhausted (re-read ListClusters),
// not found → NotFound. Context errors keep their gRPC meaning. nil → nil.
// Errors that already carry a status are returned unchanged.
func ToStatus(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrNotRunning), errors.Is(err, ErrEpochEnded), errors.Is(err, ErrNotReady),
		errors.Is(err, clusteraccess.ErrVisibilityNotLoaded):
		return status.Error(codes.Unavailable, err.Error())
	case errors.Is(err, ErrSubscriberOverflow):
		return status.Error(codes.ResourceExhausted, err.Error())
	case errors.Is(err, ErrNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, ErrSubscriptionClosed), errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, err.Error())
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, err.Error())
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	return status.Error(codes.Internal, err.Error())
}
