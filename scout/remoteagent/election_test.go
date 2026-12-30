// election_test.go verifies the writer election on a fake clientset with an
// injected writer: a writer that steps down releases the chart-owned Lease
// and sits out before campaigning again; without a Lease name the process is
// the only writer and never touches Leases. It also verifies that
// superviseIdentity adopts a renewed identity only after the spread delay and
// a recovered one at once.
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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

func discardLogger(t *testing.T) *logpkg.Logger {
	t.Helper()
	loggerConfig := logpkg.DefaultConfig()
	loggerConfig.Output = "discard"
	logger, err := logpkg.New(loggerConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	return logger
}

func leaseHolder(t *testing.T, client *fake.Clientset) string {
	t.Helper()
	lease, err := client.CoordinationV1().Leases("agent").Get(context.Background(), "agent-writer", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if lease.Spec.HolderIdentity == nil {
		return ""
	}
	return *lease.Spec.HolderIdentity
}

func waitFor(t *testing.T, within time.Duration, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestElectionReleasesTheLeaseAndSitsOutAfterStepDown(t *testing.T) {
	client := fake.NewSimpleClientset(&coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: "agent-writer", Namespace: "agent"}})
	h := newWriterHarness(writerTestIdentity(1, "current"))
	h.alwaysFail = status.Error(codes.Unavailable, "no route to gateway")
	h.stepDownAfter = 30 * time.Millisecond
	var mu sync.Mutex
	tenures := 0
	r := &runtime{
		cfg: agentconfig.AgentRuntimeConfig{
			WriterLeaseName: "agent-writer", PodName: "agent-0",
			WriterLeaseDuration: time.Second, WriterRenewDeadline: 500 * time.Millisecond, WriterRetryPeriod: 300 * time.Millisecond,
			RPCTimeout: time.Second,
		},
		kube: client, namespace: "agent", now: time.Now, logger: discardLogger(t),
	}
	r.writerFor = func(stepDown func()) *credentialWriter {
		mu.Lock()
		tenures++
		mu.Unlock()
		w := h.writer(t)
		w.stepDown = stepDown
		return w
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.runWriterElection(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()

	tenureCount := func() int {
		mu.Lock()
		defer mu.Unlock()
		return tenures
	}
	waitFor(t, 5*time.Second, "the first tenure", func() bool { return leaseHolder(t, client) == "agent-0" })
	waitFor(t, 5*time.Second, "the Lease release after stepping down", func() bool { return leaseHolder(t, client) == "" })
	// Sit-out is five retry periods (1.5s here): no new tenure in its first
	// 300ms — over a second to spare for a slow test run — and a campaign
	// soon after it.
	released := time.Now()
	time.Sleep(300 * time.Millisecond)
	if n := tenureCount(); n != 1 {
		t.Fatalf("tenures = %d within the sit-out; the stepped-down writer campaigned again at once", n)
	}
	waitFor(t, 5*time.Second, "the campaign after the sit-out", func() bool { return tenureCount() >= 2 })
	if elapsed := time.Since(released); elapsed > 4*time.Second {
		t.Fatalf("campaigned again %s after the release; the sit-out is five retry periods", elapsed)
	}
}

func TestElectionWithoutLeaseNameRunsTheOnlyWriter(t *testing.T) {
	client := fake.NewSimpleClientset()
	h := newWriterHarness(writerTestIdentity(1, "current"))
	r := &runtime{
		cfg:  agentconfig.AgentRuntimeConfig{RPCTimeout: time.Second},
		kube: client, namespace: "agent", now: time.Now, logger: discardLogger(t),
	}
	var stepDownGiven bool
	r.writerFor = func(stepDown func()) *credentialWriter {
		stepDownGiven = stepDown != nil
		return h.writer(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.runWriterElection(ctx)
	}()
	awaitPublish(t, h)
	cancel()
	<-done
	if stepDownGiven {
		t.Fatal("the only writer must not be able to step down")
	}
	for _, action := range client.Actions() {
		if action.GetResource().Resource == "leases" {
			t.Fatalf("legacy single-writer mode touched a Lease: %s", action.GetVerb())
		}
	}
}

func TestSuperviseAdoptsRenewalAfterTheSpreadAndRecoveryAtOnce(t *testing.T) {
	now := time.Now()
	current := signedTestIdentity(t, now, time.Hour)
	newRuntime := func() (*runtime, *fake.Clientset) {
		client := fake.NewSimpleClientset(&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "identity", Namespace: "agent"}, Data: encodeIdentity(current),
		})
		return &runtime{
			cfg: agentconfig.AgentRuntimeConfig{
				RenewalSwitchSpread: 5 * time.Minute,
				RetryInitialDelay:   10 * time.Millisecond, RetryMaxDelay: 40 * time.Millisecond,
			},
			identities: newIdentityStore(client, "agent", "identity"), now: time.Now, logger: discardLogger(t),
			identityWake: make(chan struct{}, 1),
			switchJitter: func(time.Duration) time.Duration { return 300 * time.Millisecond },
		}, client
	}
	persist := func(t *testing.T, client *fake.Clientset, next identity) {
		t.Helper()
		secret, err := client.CoreV1().Secrets("agent").Get(context.Background(), "identity", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		secret.Data = encodeIdentity(next)
		if _, err := client.CoreV1().Secrets("agent").Update(context.Background(), secret, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	supervise := func(r *runtime) <-chan error {
		result := make(chan error, 1)
		go func() {
			_, err := r.superviseIdentity(context.Background(), current, nil, nil)
			result <- err
		}()
		return result
	}

	t.Run("renewal waits for the spread delay", func(t *testing.T) {
		r, client := newRuntime()
		result := supervise(r)
		persist(t, client, signedTestIdentity(t, now, time.Hour))
		wake(r.identityWake)
		select {
		case err := <-result:
			t.Fatalf("renewal adopted at once (%v); the tunnels would all restart together", err)
		case <-time.After(150 * time.Millisecond):
		}
		select {
		case err := <-result:
			if err != errIdentityRotated {
				t.Fatalf("supervise returned %v, want a rotation", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("renewal never adopted")
		}
	})
	t.Run("recovery is adopted at once", func(t *testing.T) {
		r, client := newRuntime()
		result := supervise(r)
		recovered := signedTestIdentity(t, now, time.Hour)
		recovered.LifecycleGeneration = 2
		persist(t, client, recovered)
		wake(r.identityWake)
		select {
		case err := <-result:
			if err != errIdentityRotated {
				t.Fatalf("supervise returned %v, want a rotation", err)
			}
		case <-time.After(150 * time.Millisecond):
			t.Fatal("a recovered identity waited for the spread")
		}
	})
}
