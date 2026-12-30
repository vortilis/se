// manager_test.go tests the LeaseManager's parts one by one, by calling them
// directly. Whole elections between managers are manager_handover_test.go's.
package leadership

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// testLogger creates a minimal logger for tests.
func testLogger() *logpkg.Logger {
	log, _ := logpkg.New(&logpkg.Config{
		Level:     logpkg.LevelWarn,
		Format:    "text",
		Output:    "stdout",
		Component: "test",
	})
	return log
}

// testConfig returns a valid LeaseConfig for tests.
func testConfig() LeaseConfig {
	return LeaseConfig{
		LeaseDuration: 15 * time.Second,
		RenewDeadline: 10 * time.Second,
		RetryPeriod:   2 * time.Second,
	}
}

func TestNewLeaseManager_IdentityFallback(t *testing.T) {
	cs := fake.NewSimpleClientset()
	log := testLogger()

	// Empty identity should fall back to os.Hostname()
	m := NewLeaseManager(cs, "default", "", testConfig(), log)
	if m.identity == "" {
		t.Error("expected identity to be set via hostname fallback, got empty")
	}
}

func TestNewLeaseManager_ExplicitIdentity(t *testing.T) {
	cs := fake.NewSimpleClientset()
	log := testLogger()

	m := NewLeaseManager(cs, "test-ns", "pod-abc", testConfig(), log)
	if m.identity != "pod-abc" {
		t.Errorf("expected identity %q, got %q", "pod-abc", m.identity)
	}
	if m.namespace != "test-ns" {
		t.Errorf("expected namespace %q, got %q", "test-ns", m.namespace)
	}
}

func TestRunWhenLeader_RegistersMultipleConsumers(t *testing.T) {
	cs := fake.NewSimpleClientset()
	log := testLogger()
	m := NewLeaseManager(cs, "default", "pod-1", testConfig(), log)

	m.RunWhenLeader("consumer-a", func(ctx context.Context) {})
	m.RunWhenLeader("consumer-b", func(ctx context.Context) {})
	m.RunWhenLeader("consumer-c", func(ctx context.Context) {})

	if len(m.consumers) != 3 {
		t.Errorf("expected 3 consumers, got %d", len(m.consumers))
	}
	if m.consumers[0].name != "consumer-a" {
		t.Errorf("expected first consumer name %q, got %q", "consumer-a", m.consumers[0].name)
	}
}

func TestIsLeader_InitialState(t *testing.T) {
	cs := fake.NewSimpleClientset()
	log := testLogger()
	m := NewLeaseManager(cs, "default", "pod-1", testConfig(), log)

	if m.IsLeader() {
		t.Error("expected IsLeader() to be false initially")
	}
}

func TestOnStartedLeading_StartsConsumers(t *testing.T) {
	cs := fake.NewSimpleClientset()
	log := testLogger()
	m := NewLeaseManager(cs, "default", "pod-1", testConfig(), log)

	started := make(chan string, 2)
	m.RunWhenLeader("a", func(ctx context.Context) {
		started <- "a"
		<-ctx.Done()
	})
	m.RunWhenLeader("b", func(ctx context.Context) {
		started <- "b"
		<-ctx.Done()
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	consumersReady := make(chan struct{})
	readyClosed := &atomic.Bool{}

	m.onStartedLeading(ctx, consumersReady, readyClosed)

	// Verify consumersReady was closed
	select {
	case <-consumersReady:
	case <-time.After(time.Second):
		t.Fatal("consumersReady channel was not closed")
	}

	// Verify isLeader is true
	if !m.IsLeader() {
		t.Error("expected IsLeader() to be true after onStartedLeading")
	}

	// Verify both consumers started
	names := make(map[string]bool)
	for i := 0; i < 2; i++ {
		select {
		case name := <-started:
			names[name] = true
		case <-time.After(time.Second):
			t.Fatal("consumer did not start in time")
		}
	}
	if !names["a"] || !names["b"] {
		t.Errorf("expected both consumers to start, got %v", names)
	}

	// Cancel and wait for consumers to exit
	cancel()
	m.wg.Wait()
}

func TestOnStoppedLeading_CancelsConsumers(t *testing.T) {
	cs := fake.NewSimpleClientset()
	log := testLogger()
	m := NewLeaseManager(cs, "default", "pod-1", testConfig(), log)

	consumerDone := make(chan struct{})
	m.RunWhenLeader("test", func(ctx context.Context) {
		<-ctx.Done()
		close(consumerDone)
	})

	ctx, cancel := context.WithCancel(context.Background())
	consumersReady := make(chan struct{})
	readyClosed := &atomic.Bool{}

	// Start consumers
	m.onStartedLeading(ctx, consumersReady, readyClosed)
	<-consumersReady

	// Simulate leadership loss
	stoppedReady := make(chan struct{})
	stoppedClosed := &atomic.Bool{}
	m.onStoppedLeading(stoppedReady, stoppedClosed)

	// Also cancel context (simulating what le.Run does)
	cancel()

	// Consumer should have been cancelled
	select {
	case <-consumerDone:
	case <-time.After(time.Second):
		t.Fatal("consumer did not stop after onStoppedLeading + cancel")
	}

	m.wg.Wait()

	// Verify isLeader is false
	if m.IsLeader() {
		t.Error("expected IsLeader() to be false after onStoppedLeading")
	}
}

func TestOnStoppedLeading_WithoutOnStartedLeading(t *testing.T) {
	cs := fake.NewSimpleClientset()
	log := testLogger()
	m := NewLeaseManager(cs, "default", "pod-1", testConfig(), log)

	m.RunWhenLeader("test", func(ctx context.Context) {
		t.Fatal("consumer should not have been called")
	})

	consumersReady := make(chan struct{})
	readyClosed := &atomic.Bool{}

	// Call onStoppedLeading without prior onStartedLeading (acquire failed case)
	// Should not panic, consumersReady should be closed
	m.onStoppedLeading(consumersReady, readyClosed)

	select {
	case <-consumersReady:
	case <-time.After(time.Second):
		t.Fatal("consumersReady was not closed by onStoppedLeading")
	}

	// wg.Wait() should return immediately (no consumers were started)
	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("wg.Wait() did not return immediately")
	}
}

func TestConsumerPanicRecovery(t *testing.T) {
	cs := fake.NewSimpleClientset()
	log := testLogger()
	m := NewLeaseManager(cs, "default", "pod-1", testConfig(), log)

	m.RunWhenLeader("panicker", func(ctx context.Context) {
		panic("test panic")
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	consumersReady := make(chan struct{})
	readyClosed := &atomic.Bool{}

	m.onStartedLeading(ctx, consumersReady, readyClosed)
	<-consumersReady

	// Wait for panic recovery -- consumer goroutine should complete via recover
	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		// Success: goroutine finished despite panic
	case <-time.After(2 * time.Second):
		t.Fatal("consumer goroutine did not finish after panic")
	}
}

func TestWaitGroupSynchronization_SlowConsumer(t *testing.T) {
	cs := fake.NewSimpleClientset()
	log := testLogger()
	m := NewLeaseManager(cs, "default", "pod-1", testConfig(), log)

	consumerRunning := make(chan struct{})
	m.RunWhenLeader("slow", func(ctx context.Context) {
		close(consumerRunning)
		// Simulate slow consumer
		time.Sleep(200 * time.Millisecond)
	})

	ctx, cancel := context.WithCancel(context.Background())
	consumersReady := make(chan struct{})
	readyClosed := &atomic.Bool{}

	m.onStartedLeading(ctx, consumersReady, readyClosed)
	<-consumersReady
	<-consumerRunning // consumer is running

	cancel()

	// wg.Wait should block until slow consumer finishes
	start := time.Now()
	m.wg.Wait()
	elapsed := time.Since(start)

	if elapsed < 100*time.Millisecond {
		t.Errorf("wg.Wait() returned too quickly (%v), expected slow consumer to delay it", elapsed)
	}
}

func TestStopReturnsAfterStartContextCancelled(t *testing.T) {
	cs := fake.NewSimpleClientset()
	log := testLogger()
	m := NewLeaseManager(cs, "default", "pod-1", testConfig(), log)

	ctx, cancel := context.WithCancel(context.Background())

	// Start blocks for as long as the manager runs for election.
	go m.Start(ctx)

	// Give Start time to enter the loop
	time.Sleep(100 * time.Millisecond)

	cancel()

	// Stop should return after Start exits
	done := make(chan struct{})
	go func() {
		m.Stop()
		close(done)
	}()

	select {
	case <-done:
		// Success
	case <-time.After(5 * time.Second):
		t.Fatal("Stop() did not return after context cancellation")
	}
}

func TestConsumersReadyClosedByOnStartedLeading(t *testing.T) {
	cs := fake.NewSimpleClientset()
	log := testLogger()
	m := NewLeaseManager(cs, "default", "pod-1", testConfig(), log)

	m.RunWhenLeader("test", func(ctx context.Context) {
		<-ctx.Done()
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	consumersReady := make(chan struct{})
	readyClosed := &atomic.Bool{}

	m.onStartedLeading(ctx, consumersReady, readyClosed)

	// consumersReady should be closed after wg.Add calls
	select {
	case <-consumersReady:
		if !readyClosed.Load() {
			t.Error("readyClosed should be true after onStartedLeading")
		}
	case <-time.After(time.Second):
		t.Fatal("consumersReady not closed by onStartedLeading")
	}

	cancel()
	m.wg.Wait()
}

func TestDoubleCloseProtection(t *testing.T) {
	// Verify that calling both onStartedLeading and onStoppedLeading
	// with the same consumersReady/readyClosed does not panic.
	cs := fake.NewSimpleClientset()
	log := testLogger()
	m := NewLeaseManager(cs, "default", "pod-1", testConfig(), log)

	m.RunWhenLeader("test", func(ctx context.Context) {
		<-ctx.Done()
	})

	ctx, cancel := context.WithCancel(context.Background())
	consumersReady := make(chan struct{})
	readyClosed := &atomic.Bool{}

	// Both callbacks try to close consumersReady -- should not panic
	m.onStartedLeading(ctx, consumersReady, readyClosed)
	m.onStoppedLeading(consumersReady, readyClosed)
	cancel()
	m.wg.Wait()
}

func TestConcurrentRunWhenLeader(t *testing.T) {
	cs := fake.NewSimpleClientset()
	log := testLogger()
	m := NewLeaseManager(cs, "default", "pod-1", testConfig(), log)

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			m.RunWhenLeader("consumer", func(ctx context.Context) {})
		}(i)
	}
	wg.Wait()

	if len(m.consumers) != 10 {
		t.Errorf("expected 10 consumers, got %d", len(m.consumers))
	}
}
