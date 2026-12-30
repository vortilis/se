// readiness.go implements the per-epoch readiness deadline: a cold
// start and a change of leader.
//
// Each epoch has ONE deadline, fixed at Run start (start + ReadyTimeout). A
// read waits only for what the viewer's answer depends on, and never past the
// deadline:
//  1. the visibility policy, for a non-admin viewer that decides by
//     it. This comes FIRST because the policy tells which sources matter: a
//     non-admin shown an agent by a group entry depends on the registry, and
//     deciding that from a not-yet-loaded policy would serve a List without
//     the agent on a cold start. Past the deadline a still-missing policy is
//     clusteraccess.ErrVisibilityNotLoaded (→ Unavailable): visibility is never
//     widened, and never silently narrowed to "nothing" either.
//  2. the sources whose provider the viewer can see. Past the deadline the
//     viewer gets what exists (the direct part) and late agent members arrive
//     as ADDED. A viewer that cannot see agent members never waits for the
//     registry source — its view does not depend on it.
//
// Outside an epoch every read fails fast with ErrNotRunning, which the
// service maps to Unavailable instead of answering with an empty list.
package catalog

import (
	"context"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"
)

// WaitReady blocks until the policy (when the viewer needs it) is loaded and
// every source the viewer depends on delivered its first snapshot, the epoch
// deadline passed, ctx ended or the epoch ended. Returns ErrNotRunning outside
// an epoch (or when it ends while waiting), ctx.Err() when ctx ends first,
// clusteraccess.ErrVisibilityNotLoaded when the deadline passed without the
// policy the viewer needs, nil otherwise — including on a source deadline
// expiry, which is not an error: the caller serves the partial view.
func (c *Catalog) WaitReady(ctx context.Context, viewer Viewer) error {
	_, err := c.waitReady(ctx, viewer)
	return err
}

func (c *Catalog) waitReady(ctx context.Context, viewer Viewer) (*epochState, error) {
	c.mu.RLock()
	state := c.state
	c.mu.RUnlock()
	if state == nil {
		return nil, ErrNotRunning
	}
	if err := c.waitPolicy(ctx, state, viewer); err != nil {
		return nil, err
	}

	// The expected sources are derived only now, from the loaded policy.
	c.mu.RLock()
	var pending []<-chan struct{}
	for _, source := range state.sources {
		if !source.isReady && viewer.SeesProvider(source.descriptor.Provider) {
			pending = append(pending, source.ready)
		}
	}
	c.mu.RUnlock()
	if len(pending) == 0 {
		return state, nil
	}
	remaining := time.Until(state.deadline)
	if remaining <= 0 {
		return state, nil
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	for _, ready := range pending {
		select {
		case <-ready:
		case <-timer.C:
			return state, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-state.ctx.Done():
			return nil, ErrNotRunning
		}
	}
	return state, nil
}

func timestampOrNil(t time.Time) *timestamppb.Timestamp {
	if t.IsZero() {
		return nil
	}
	return timestamppb.New(t)
}
