// feed_report_test.go tests that the consumer tells why the policy feed does not
// come, and that it came: without it a wrong certificate or token shows only as a
// stale authority.
package pfauthority

import (
	"context"
	"errors"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/core/session"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

func TestConsumer_ReportsAFeedThatFailsAndOneThatComes(t *testing.T) {
	refused := errors.New("certificate signed by unknown authority")
	attempts := 0
	client := &FakeAuthorityClient{
		SubscribeFunc: func(context.Context, *controlv1.WatchPortForwardPolicyRequest) (PolicySubscription, error) {
			attempts++ // Run is the only caller
			if attempts == 1 {
				return nil, refused
			}
			events := make(chan *controlv1.WatchPortForwardPolicyResponse, 1)
			events <- policySnapshot("epoch", 1, true)
			return &FakePolicySubscription{EventChannel: events}, nil
		},
		ReconcileFunc: func(context.Context, *controlv1.ReconcilePortForwardsRequest) (*controlv1.ReconcilePortForwardsResponse, error) {
			return &controlv1.ReconcilePortForwardsResponse{AuthorityEpoch: "epoch", SnapshotSequence: 1, DeploymentAllowed: true}, nil
		},
	}
	consumer, err := NewConsumer("pf", client, NewCache(time.Minute, time.Minute),
		&FakeActiveSessionSnapshot{SnapshotFunc: func() []controlv1.ActivePortForward { return nil }},
		&FakeSessionFinalizer{FinalizeFunc: func(string, session.FinalizeReason) session.FinalizeResult { return session.FinalizeResult{} },
			ShutdownFunc: func(context.Context) error { return nil }},
		testReconcileObserver{}, 10*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	reports := make(chan error, 8)
	consumer.ReportTo(func(err error) { reports <- err })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { consumer.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	for _, want := range []error{refused, nil} {
		select {
		case got := <-reports:
			if !errors.Is(got, want) {
				t.Fatalf("report = %v, want %v", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no report, want %v", want)
		}
	}
}
