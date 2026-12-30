// fakes_test.go provides function-backed doubles of the control plane's
// interfaces (contracts.go) for the consumer and cache tests.
package pfauthority

import (
	"context"
	"sync"

	"vortilis.com/vorpilot/internal/core/session"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

// FakeAuthorityClient is a function-backed AuthorityClient test double.
type FakeAuthorityClient struct {
	AdmitFunc     func(context.Context, *controlv1.AdmitPortForwardRequest) (*controlv1.AdmitPortForwardResponse, error)
	ReconcileFunc func(context.Context, *controlv1.ReconcilePortForwardsRequest) (*controlv1.ReconcilePortForwardsResponse, error)
	TouchFunc     func(context.Context, *controlv1.TouchPortForwardsRequest) (*controlv1.TouchPortForwardsResponse, error)
	ReleaseFunc   func(context.Context, *controlv1.ReleasePortForwardRequest) (*controlv1.ReleasePortForwardResponse, error)
	SubscribeFunc func(context.Context, *controlv1.WatchPortForwardPolicyRequest) (PolicySubscription, error)
}

// AdmitPortForward delegates to AdmitFunc.
func (f *FakeAuthorityClient) AdmitPortForward(ctx context.Context, req *controlv1.AdmitPortForwardRequest) (*controlv1.AdmitPortForwardResponse, error) {
	return f.AdmitFunc(ctx, req)
}

// ReconcilePortForwards delegates to ReconcileFunc.
func (f *FakeAuthorityClient) ReconcilePortForwards(ctx context.Context, req *controlv1.ReconcilePortForwardsRequest) (*controlv1.ReconcilePortForwardsResponse, error) {
	return f.ReconcileFunc(ctx, req)
}

// TouchPortForwards delegates to TouchFunc.
func (f *FakeAuthorityClient) TouchPortForwards(ctx context.Context, req *controlv1.TouchPortForwardsRequest) (*controlv1.TouchPortForwardsResponse, error) {
	return f.TouchFunc(ctx, req)
}

// ReleasePortForward delegates to ReleaseFunc; without one it succeeds.
func (f *FakeAuthorityClient) ReleasePortForward(ctx context.Context, req *controlv1.ReleasePortForwardRequest) (*controlv1.ReleasePortForwardResponse, error) {
	if f.ReleaseFunc == nil {
		return &controlv1.ReleasePortForwardResponse{}, nil
	}
	return f.ReleaseFunc(ctx, req)
}

// Subscribe delegates to SubscribeFunc.
func (f *FakeAuthorityClient) Subscribe(ctx context.Context, req *controlv1.WatchPortForwardPolicyRequest) (PolicySubscription, error) {
	return f.SubscribeFunc(ctx, req)
}

// FakePolicySubscription is an idempotently unsubscribed event source. Tests
// own and close the supplied channel after their producer exits.
type FakePolicySubscription struct {
	EventChannel    <-chan *controlv1.WatchPortForwardPolicyResponse
	UnsubscribeFunc func()
	once            sync.Once
}

// Events returns the single-consumer event channel.
func (f *FakePolicySubscription) Events() <-chan *controlv1.WatchPortForwardPolicyResponse {
	return f.EventChannel
}

// Unsubscribe invokes UnsubscribeFunc at most once.
func (f *FakePolicySubscription) Unsubscribe() {
	f.once.Do(func() {
		if f.UnsubscribeFunc != nil {
			f.UnsubscribeFunc()
		}
	})
}

// FakeSessionFinalizer is a function-backed SessionFinalizer test double.
type FakeSessionFinalizer struct {
	FinalizeFunc func(string, session.FinalizeReason) session.FinalizeResult
	ShutdownFunc func(context.Context) error
}

// Finalize delegates to FinalizeFunc.
func (f *FakeSessionFinalizer) Finalize(sessionID string, reason session.FinalizeReason) session.FinalizeResult {
	return f.FinalizeFunc(sessionID, reason)
}

// Shutdown delegates to ShutdownFunc.
func (f *FakeSessionFinalizer) Shutdown(ctx context.Context) error {
	return f.ShutdownFunc(ctx)
}

// FakeActiveSessionSnapshot is a function-backed reconcile snapshot source.
type FakeActiveSessionSnapshot struct {
	SnapshotFunc func() []controlv1.ActivePortForward
}

// SnapshotActivePortForwards delegates to SnapshotFunc.
func (f *FakeActiveSessionSnapshot) SnapshotActivePortForwards() []controlv1.ActivePortForward {
	return f.SnapshotFunc()
}

var (
	_ AuthorityClient       = (*FakeAuthorityClient)(nil)
	_ PolicySubscription    = (*FakePolicySubscription)(nil)
	_ SessionFinalizer      = (*FakeSessionFinalizer)(nil)
	_ ActiveSessionSnapshot = (*FakeActiveSessionSnapshot)(nil)
)
