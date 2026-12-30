// manager_handover_test.go covers the leadership handover of a replica's
// shutdown and start against the fake clientset's Lease: StepDown releases a
// held Lease and leaves the election for good (also before Start, while
// waiting for Ready, and on a follower without moving the leader); with
// WaitForPodReady a pod that is not Ready does not campaign, a transient
// readiness read failure keeps it waiting and a permanent one lets it join;
// a late OnStartedLeading after the round ended does not lead.
package leadership

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const handoverNamespace = "vorp-system"

// handoverConfig is a fast election that client-go accepts.
func handoverConfig() LeaseConfig {
	return LeaseConfig{
		LeaseDuration:   3 * time.Second,
		RenewDeadline:   2 * time.Second,
		RetryPeriod:     200 * time.Millisecond,
		PodLabelTimeout: time.Second,
	}
}

func handoverPod(name string, ready bool) *corev1.Pod {
	status := corev1.ConditionFalse
	if ready {
		status = corev1.ConditionTrue
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: handoverNamespace},
		Status:     corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: status}}},
	}
}

func leaseHolder(t *testing.T, cs *fake.Clientset) (string, bool) {
	t.Helper()
	lease, err := cs.CoordinationV1().Leases(handoverNamespace).Get(context.Background(), DefaultLeaseName, metav1.GetOptions{})
	if err != nil {
		return "", false
	}
	if lease.Spec.HolderIdentity == nil {
		return "", true
	}
	return *lease.Spec.HolderIdentity, true
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func startManager(t *testing.T, m *LeaseManager) <-chan struct{} {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		m.Start(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-returned
	})
	return returned
}

func TestStepDown_ReleasesTheLeaseAndLeavesTheElection(t *testing.T) {
	cs := fake.NewSimpleClientset(handoverPod("pod-1", true))
	m := NewLeaseManager(cs, handoverNamespace, "pod-1", handoverConfig(), testLogger())
	returned := startManager(t, m)
	eventually(t, "leadership", m.IsLeader)

	if !m.StepDown() {
		t.Fatal("StepDown did not see the election end")
	}
	select { // Start's own wrapper closes returned just after Start's done
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("Start still runs after StepDown returned")
	}
	if m.IsLeader() {
		t.Fatal("still the leader after StepDown")
	}
	if holder, _ := leaseHolder(t, cs); holder != "" {
		t.Fatalf("Lease holder = %q after StepDown, want released", holder)
	}
	if !m.StepDown() {
		t.Fatal("a second StepDown is not a no-op")
	}
}

func TestStepDown_BeforeStartKeepsOutOfTheElection(t *testing.T) {
	cs := fake.NewSimpleClientset(handoverPod("pod-1", true))
	m := NewLeaseManager(cs, handoverNamespace, "pod-1", handoverConfig(), testLogger())
	if !m.StepDown() {
		t.Fatal("StepDown without Start reported a timeout")
	}
	returned := startManager(t, m)
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("Start campaigned after StepDown")
	}
	if _, exists := leaseHolder(t, cs); exists {
		t.Fatal("a stepped-down manager created the Lease")
	}
	m.Stop() // returns: Start has returned
}

func TestWaitForPodReady_NoCampaignUntilThePodIsReady(t *testing.T) {
	cs := fake.NewSimpleClientset(handoverPod("pod-1", false))
	cfg := handoverConfig()
	cfg.WaitForPodReady = true
	m := NewLeaseManager(cs, handoverNamespace, "pod-1", cfg, testLogger())
	startManager(t, m)

	time.Sleep(5 * cfg.RetryPeriod)
	if _, exists := leaseHolder(t, cs); exists || m.IsLeader() {
		t.Fatal("a pod that is not Ready campaigned for the Lease")
	}

	if _, err := cs.CoreV1().Pods(handoverNamespace).UpdateStatus(context.Background(), handoverPod("pod-1", true), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "leadership once the pod is Ready", m.IsLeader)
}

func TestWaitForPodReady_UnreadablePodJoinsTheElection(t *testing.T) {
	cs := fake.NewSimpleClientset() // GET answers NotFound
	cfg := handoverConfig()
	cfg.WaitForPodReady = true
	cfg.DisablePodLabel = true
	m := NewLeaseManager(cs, handoverNamespace, "pod-1", cfg, testLogger())
	startManager(t, m)
	eventually(t, "leadership despite the failed readiness read", m.IsLeader)
}

func TestWaitForPodReady_TransientErrorKeepsWaitingPermanentJoins(t *testing.T) {
	t.Run("transient", func(t *testing.T) {
		cs := fake.NewSimpleClientset(handoverPod("pod-1", true))
		var failing atomic.Bool
		failing.Store(true)
		cs.PrependReactor("get", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
			if failing.Load() {
				return true, nil, apierrors.NewInternalError(errors.New("etcd timeout"))
			}
			return false, nil, nil
		})
		cfg := handoverConfig()
		cfg.WaitForPodReady = true
		m := NewLeaseManager(cs, handoverNamespace, "pod-1", cfg, testLogger())
		startManager(t, m)
		time.Sleep(5 * cfg.RetryPeriod)
		if _, exists := leaseHolder(t, cs); exists || m.IsLeader() {
			t.Fatal("a transient readiness read failure joined the election")
		}
		failing.Store(false)
		eventually(t, "leadership once the readiness read works", m.IsLeader)
	})
	t.Run("forbidden", func(t *testing.T) {
		cs := fake.NewSimpleClientset(handoverPod("pod-1", false))
		cs.PrependReactor("get", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(corev1.Resource("pods"), "pod-1", errors.New("no RBAC"))
		})
		cfg := handoverConfig()
		cfg.WaitForPodReady = true
		cfg.DisablePodLabel = true
		m := NewLeaseManager(cs, handoverNamespace, "pod-1", cfg, testLogger())
		startManager(t, m)
		eventually(t, "leadership despite a readiness read that can never work", m.IsLeader)
	})
}

func TestStepDown_WhileWaitingForReady(t *testing.T) {
	cs := fake.NewSimpleClientset(handoverPod("pod-1", false))
	cfg := handoverConfig()
	cfg.WaitForPodReady = true
	m := NewLeaseManager(cs, handoverNamespace, "pod-1", cfg, testLogger())
	returned := startManager(t, m)
	time.Sleep(2 * cfg.RetryPeriod)
	if !m.StepDown() {
		t.Fatal("StepDown did not end a Start waiting for Ready")
	}
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("Start still waits after StepDown")
	}
	if _, exists := leaseHolder(t, cs); exists {
		t.Fatal("the Lease was created by a manager that never became Ready")
	}
}

func TestStepDown_FollowerLeavesTheLeaderInPlace(t *testing.T) {
	cs := fake.NewSimpleClientset(handoverPod("pod-1", true), handoverPod("pod-2", true))
	leader := NewLeaseManager(cs, handoverNamespace, "pod-1", handoverConfig(), testLogger())
	startManager(t, leader)
	eventually(t, "pod-1 leading", leader.IsLeader)
	follower := NewLeaseManager(cs, handoverNamespace, "pod-2", handoverConfig(), testLogger())
	returned := startManager(t, follower)
	time.Sleep(3 * handoverConfig().RetryPeriod)

	if !follower.StepDown() {
		t.Fatal("a follower's StepDown did not return")
	}
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("the follower's Start still runs after StepDown")
	}
	if holder, _ := leaseHolder(t, cs); holder != "pod-1" || !leader.IsLeader() || follower.IsLeader() {
		t.Fatalf("Lease holder = %q, leader %v, follower %v; want pod-1 still leading", holder, leader.IsLeader(), follower.IsLeader())
	}
}

// client-go runs OnStartedLeading in its own goroutine: when the round's
// context is cancelled right after the acquire, it can run after
// OnStoppedLeading. That late start must not make the replica a leader.
func TestOnStartedLeading_AfterTheRoundEndedDoesNotLead(t *testing.T) {
	for name, cancelled := range map[string]bool{"after OnStoppedLeading": false, "cancelled context": true} {
		t.Run(name, func(t *testing.T) {
			m := NewLeaseManager(fake.NewSimpleClientset(), handoverNamespace, "pod-1", handoverConfig(), testLogger())
			var started atomic.Bool
			m.RunWhenLeader("probe", func(context.Context) { started.Store(true) })
			ready, readyClosed := make(chan struct{}), &atomic.Bool{}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if cancelled {
				cancel()
			} else {
				m.onStoppedLeading(ready, readyClosed)
			}
			m.onStartedLeading(ctx, ready, readyClosed)
			select {
			case <-ready:
			default:
				t.Fatal("consumersReady left open: the Start loop would hang")
			}
			m.wg.Wait()
			if m.IsLeader() || started.Load() {
				t.Fatalf("leader %v, consumer started %v after the round ended", m.IsLeader(), started.Load())
			}
			if _, _, ok := m.CurrentEpoch(); ok {
				t.Fatal("an epoch was published after the round ended")
			}
		})
	}
}

func TestWithoutWaitForPodReady_ANotReadyPodCampaigns(t *testing.T) {
	cs := fake.NewSimpleClientset(handoverPod("pod-1", false))
	m := NewLeaseManager(cs, handoverNamespace, "pod-1", handoverConfig(), testLogger())
	startManager(t, m)
	eventually(t, "leadership without the readiness wait", m.IsLeader)
}
