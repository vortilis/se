// runtime_run_test.go verifies the serve loop every replica runs, with the
// gateway-facing serve injected: a replica never writes the identity Secret or
// enrolls on its own, a writer's wake starts serving at once, a rejected
// identity asks the local writer to recover, and a rotation restarts serving
// without backoff. It also covers the watchdog's Lease classification.
package remoteagent

import (
	"context"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

type serveCall struct {
	identity identity
}

// newServeLoopRuntime builds a runtime whose serve is the given stub.
func newServeLoopRuntime(t *testing.T, client *fake.Clientset, serve func(context.Context, identity) (time.Duration, error)) *runtime {
	t.Helper()
	loggerConfig := logpkg.DefaultConfig()
	loggerConfig.Output = "discard"
	logger, err := logpkg.New(loggerConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	return &runtime{
		cfg:          agentconfig.AgentRuntimeConfig{RetryInitialDelay: 20 * time.Millisecond, RetryMaxDelay: 10 * time.Second},
		identities:   newIdentityStore(client, "agent", "identity"),
		now:          time.Now,
		logger:       logger,
		identityWake: make(chan struct{}, 1),
		recovery:     make(chan struct{}, 1),
		serve:        serve,
	}
}

// runServeLoop runs r.run until the returned stop is called.
func runServeLoop(t *testing.T, r *runtime) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = r.run(ctx)
	}()
	return func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("serve loop did not stop")
		}
	}
}

func secretWrites(client *fake.Clientset) int {
	n := 0
	for _, action := range client.Actions() {
		if action.GetResource().Resource == "secrets" && action.GetVerb() != "get" {
			n++
		}
	}
	return n
}

func TestServeLoopWaitsForTheWriterWithoutWritingOrEnrolling(t *testing.T) {
	// A fresh chart install: not even an installation ID yet. Creating it is
	// the writer's job too.
	client := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "identity", Namespace: "agent"},
	})
	served := make(chan serveCall, 4)
	r := newServeLoopRuntime(t, client, func(ctx context.Context, current identity) (time.Duration, error) {
		served <- serveCall{identity: current}
		<-ctx.Done()
		return 0, nil
	})
	// Only a writer ever wakes serve; with no writer a large backoff proves
	// the wake, not the retry timer, starts serving.
	r.cfg.RetryInitialDelay = 10 * time.Second
	stop := runServeLoop(t, r)
	defer stop()

	time.Sleep(100 * time.Millisecond)
	if len(served) != 0 {
		t.Fatal("served without a persisted certificate")
	}
	if writes := secretWrites(client); writes != 0 {
		t.Fatalf("a serving replica wrote the identity Secret %d times", writes)
	}

	written := signedTestIdentity(t, time.Now(), time.Hour)
	secret, err := client.CoreV1().Secrets("agent").Get(context.Background(), "identity", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	secret.Data = encodeIdentity(written)
	if _, err := client.CoreV1().Secrets("agent").Update(context.Background(), secret, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	wake(r.identityWake)
	select {
	case call := <-served:
		if !call.identity.sameCredential(written) {
			t.Fatal("served an identity other than the persisted one")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the writer's wake did not start serving")
	}
}

func TestServeLoopAsksTheLocalWriterToRecoverARejectedIdentity(t *testing.T) {
	current := signedTestIdentity(t, time.Now(), time.Hour)
	client := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "identity", Namespace: "agent"}, Data: encodeIdentity(current),
	})
	r := newServeLoopRuntime(t, client, func(context.Context, identity) (time.Duration, error) {
		return 0, status.Error(codes.Unauthenticated, "agent certificate is not current")
	})
	stop := runServeLoop(t, r)
	defer stop()

	select {
	case <-r.recovery:
	case <-time.After(2 * time.Second):
		t.Fatal("a rejected identity did not signal the local writer")
	}
	if writes := secretWrites(client); writes != 0 {
		t.Fatalf("serve wrote the identity Secret %d times instead of leaving recovery to the writer", writes)
	}
}

func TestServeLoopRestartsAtOnceAfterARotation(t *testing.T) {
	current := signedTestIdentity(t, time.Now(), time.Hour)
	client := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "identity", Namespace: "agent"}, Data: encodeIdentity(current),
	})
	var mu sync.Mutex
	calls := 0
	second := make(chan struct{})
	r := newServeLoopRuntime(t, client, func(ctx context.Context, _ identity) (time.Duration, error) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n == 1 {
			return 0, errIdentityRotated
		}
		close(second)
		<-ctx.Done()
		return 0, nil
	})
	r.cfg.RetryInitialDelay = 10 * time.Second
	stop := runServeLoop(t, r)
	defer stop()

	select {
	case <-second:
	case <-time.After(2 * time.Second):
		t.Fatal("a rotation waited for backoff instead of serving the new identity at once")
	}
}

func TestWriterLeaseObserverReportsOnlyLeasesNobodyKeeps(t *testing.T) {
	const leaseDuration = 15 * time.Second
	start := time.Now()
	leaseOf := func(holder string, renew time.Time) *coordinationv1.Lease {
		lease := &coordinationv1.Lease{}
		if holder != "" || !renew.IsZero() {
			lease.Spec.HolderIdentity = &holder
		}
		if !renew.IsZero() {
			renewed := metav1.NewMicroTime(renew)
			lease.Spec.RenewTime = &renewed
		}
		return lease
	}
	resource := schema.GroupResource{Group: "coordination.k8s.io", Resource: "leases"}
	tick := func(n int) time.Time { return start.Add(time.Duration(n) * 4 * leaseDuration) }

	t.Run("missing or forbidden at once", func(t *testing.T) {
		o := &writerLeaseObserver{leaseDuration: leaseDuration}
		if o.problem(nil, apierrors.NewNotFound(resource, "writer"), tick(0)) == "" {
			t.Fatal("missing Lease not reported")
		}
		if o.problem(nil, apierrors.NewForbidden(resource, "writer", nil), tick(1)) == "" {
			t.Fatal("forbidden Lease not reported")
		}
		if o.problem(nil, apierrors.NewTimeoutError("slow", 1), tick(2)) != "" {
			t.Fatal("transient read error reported")
		}
	})
	t.Run("holder that keeps renewing, even with a skewed clock", func(t *testing.T) {
		o := &writerLeaseObserver{leaseDuration: leaseDuration}
		skew := -time.Hour // the holder's node clock is an hour behind
		for n := 0; n < 4; n++ {
			if got := o.problem(leaseOf("agent-0", tick(n).Add(skew)), nil, tick(n)); got != "" {
				t.Fatalf("tick %d: renewing holder reported: %s", n, got)
			}
		}
	})
	t.Run("handover through an empty holder", func(t *testing.T) {
		o := &writerLeaseObserver{leaseDuration: leaseDuration}
		_ = o.problem(leaseOf("agent-0", tick(0)), nil, tick(0))
		if got := o.problem(leaseOf("", tick(1)), nil, tick(1)); got != "" {
			t.Fatalf("released Lease reported during a handover: %s", got)
		}
		if got := o.problem(leaseOf("agent-1", tick(2)), nil, tick(2)); got != "" {
			t.Fatalf("new holder reported: %s", got)
		}
	})
	t.Run("abandoned Lease after the second unchanged observation", func(t *testing.T) {
		o := &writerLeaseObserver{leaseDuration: leaseDuration}
		frozen := leaseOf("agent-0", tick(0))
		if got := o.problem(frozen, nil, tick(0)); got != "" {
			t.Fatalf("first observation reported: %s", got)
		}
		if got := o.problem(frozen, nil, tick(1)); got == "" {
			t.Fatal("a holder that stopped renewing was not reported")
		}
		never := &writerLeaseObserver{leaseDuration: leaseDuration}
		_ = never.problem(leaseOf("", time.Time{}), nil, tick(0))
		if got := never.problem(leaseOf("", time.Time{}), nil, tick(1)); got == "" {
			t.Fatal("a Lease nobody holds was not reported")
		}
	})
}
