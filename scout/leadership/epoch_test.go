// epoch_test.go verifies each leadership tenure has a cancellable unique epoch.
package leadership

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"
)

func TestLeaseManager_CurrentEpochCancelsOnLeadershipLoss(t *testing.T) {
	manager := NewLeaseManager(fake.NewSimpleClientset(), "default", "pod", testConfig(), testLogger())
	leaderCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	closed := &atomic.Bool{}
	manager.onStartedLeading(leaderCtx, ready, closed)
	<-ready
	first, epochCtx, ok := manager.CurrentEpoch()
	if !ok || first == "" || epochCtx.Err() != nil {
		t.Fatalf("epoch=%q ok=%v err=%v", first, ok, epochCtx.Err())
	}

	stoppedReady := make(chan struct{})
	stoppedClosed := &atomic.Bool{}
	manager.onStoppedLeading(stoppedReady, stoppedClosed)
	select {
	case <-epochCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("epoch context was not cancelled")
	}
	if _, _, ok := manager.CurrentEpoch(); ok {
		t.Fatal("follower exposed a current epoch")
	}

	secondReady := make(chan struct{})
	secondClosed := &atomic.Bool{}
	manager.onStartedLeading(leaderCtx, secondReady, secondClosed)
	<-secondReady
	second, _, ok := manager.CurrentEpoch()
	if !ok || second == first {
		t.Fatalf("second epoch=%q first=%q ok=%v", second, first, ok)
	}
	manager.onStoppedLeading(make(chan struct{}), &atomic.Bool{})
}
