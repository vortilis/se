// subscription.go is the per-subscriber half of the catalog fan-out.
//
// Two delivery classes:
//   - CLUSTER DELTAS (ADDED/MODIFIED/REMOVED) go through a bounded channel. The
//     core offers them under its lock with a non-blocking send; a full buffer
//     TERMINATES the subscription with ErrSubscriberOverflow (→ ResourceExhausted)
//     instead of dropping silently. The initial snapshot never passes through
//     this buffer: Subscribe returns it together with the registration.
//   - LOSSY (VALIDATION_PROGRESS, HEARTBEAT) never terminate anything. Progress
//     is a single last-wins slot, offered only to subscribers that see every
//     direct member; heartbeat comes from the caller's ticker
//     channel, which coalesces by itself.
//
// The delta channel is set once and never closed (a send on a
// closed channel panics): termination is signaled by closing done, and err is
// written exactly once before that close, so readers that observed done read
// it race-free.
package catalog

import (
	"context"
	"sync"
	"time"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
)

// Subscription is one WatchClusters subscriber. Next is meant for a single
// consumer goroutine; Close may be called from anywhere, any number of times.
type Subscription struct {
	catalog *Catalog
	state   *epochState
	viewer  Viewer

	deltas chan *pbv1.ClusterUpdate // set once — never rebound or closed

	// seesAllDirect gates VALIDATION_PROGRESS (policy.go): the pass covers
	// every direct cluster, so only a viewer that sees all of them gets it.
	// Guarded by catalog.mu: written under the write lock (Subscribe,
	// reresolveLocked, SetPolicy), read under the read lock (sink.Progress).
	seesAllDirect bool

	progressMu     sync.Mutex
	progress       *pbv1.ValidationProgress
	progressSignal chan struct{} // cap 1, coalescing wake-up

	done     chan struct{}
	termOnce sync.Once
	err      error // written once inside termOnce, before close(done)

	stopMu     sync.Mutex
	stopCtx    func() bool // unregisters the ctx AfterFunc
	stopClosed bool
}

func newSubscription(catalog *Catalog, state *epochState, viewer Viewer, bufferSize int) *Subscription {
	return &Subscription{
		catalog:        catalog,
		state:          state,
		viewer:         viewer,
		deltas:         make(chan *pbv1.ClusterUpdate, bufferSize),
		progressSignal: make(chan struct{}, 1),
		done:           make(chan struct{}),
	}
}

// Next blocks until the next update and returns it. Priority: termination,
// then buffered cluster deltas (FIFO), then the latest progress, then a
// heartbeat when the heartbeat channel fires (pass a time.Ticker's C; nil
// disables heartbeats). Returns ErrSubscriberOverflow, ErrEpochEnded,
// ErrSubscriptionClosed or ctx.Err() when the subscription can deliver no more.
func (s *Subscription) Next(ctx context.Context, heartbeat <-chan time.Time) (*pbv1.ClusterUpdate, error) {
	for {
		select {
		case <-s.done:
			return nil, s.err
		default:
		}
		select {
		case update := <-s.deltas:
			return update, nil
		default:
		}
		if progress := s.takeProgress(); progress != nil {
			return progressUpdate(progress), nil
		}
		select {
		case <-s.done:
			return nil, s.err
		case update := <-s.deltas:
			return update, nil
		case <-s.progressSignal:
			// Re-check from the top: the slot may already have been taken.
		case <-heartbeat:
			return &pbv1.ClusterUpdate{Action: pbv1.ClusterUpdate_HEARTBEAT}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Done is closed when the subscription is terminated (overflow, epoch end,
// Close). Err reports why once Done is closed.
func (s *Subscription) Done() <-chan struct{} { return s.done }

// Err returns the termination reason, nil while the subscription is live.
func (s *Subscription) Err() error {
	select {
	case <-s.done:
		return s.err
	default:
		return nil
	}
}

// Close unregisters the subscription. Idempotent; safe concurrently with Next.
func (s *Subscription) Close() {
	s.catalog.unsubscribe(s)
	s.terminate(ErrSubscriptionClosed)
	s.stopMu.Lock()
	s.stopClosed = true
	stop := s.stopCtx
	s.stopCtx = nil
	s.stopMu.Unlock()
	if stop != nil {
		stop()
	}
}

// bindContext closes the subscription when ctx ends (client went away without
// calling Close). Called once, after registration.
func (s *Subscription) bindContext(ctx context.Context) {
	stop := context.AfterFunc(ctx, s.Close)
	s.stopMu.Lock()
	if s.stopClosed {
		s.stopMu.Unlock()
		stop()
		return
	}
	s.stopCtx = stop
	s.stopMu.Unlock()
}

// offerDelta is the non-blocking delta send. CALLER HOLDS catalog.mu (write),
// which serializes offers against registration and snapshot. false = full.
func (s *Subscription) offerDelta(update *pbv1.ClusterUpdate) bool {
	select {
	case s.deltas <- update:
		return true
	default:
		return false
	}
}

// offerProgress stores the latest progress (last wins) and wakes Next.
func (s *Subscription) offerProgress(progress *pbv1.ValidationProgress) {
	s.progressMu.Lock()
	s.progress = progress
	s.progressMu.Unlock()
	select {
	case s.progressSignal <- struct{}{}:
	default:
	}
}

func (s *Subscription) takeProgress() *pbv1.ValidationProgress {
	s.progressMu.Lock()
	defer s.progressMu.Unlock()
	progress := s.progress
	s.progress = nil
	return progress
}

// terminate ends the subscription once; later calls keep the first reason.
func (s *Subscription) terminate(err error) {
	s.termOnce.Do(func() {
		s.err = err
		close(s.done)
	})
}

func progressUpdate(progress *pbv1.ValidationProgress) *pbv1.ClusterUpdate {
	return &pbv1.ClusterUpdate{Action: pbv1.ClusterUpdate_VALIDATION_PROGRESS, Progress: progress}
}
