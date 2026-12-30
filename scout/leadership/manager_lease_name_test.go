// Package leadership tests for the LeaseName and DisablePodLabel options that
// let a holder other than the Scout server (the spoke remote agent) elect under
// its own Lease without touching the "scout-role" pod label.
package leadership

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestLeaseConfigLeaseNameDefaultsToScoutLeader(t *testing.T) {
	assert.Equal(t, DefaultLeaseName, LeaseConfig{}.leaseName())
	assert.Equal(t, "agent-writer", LeaseConfig{LeaseName: "agent-writer"}.leaseName())
}

func TestStartElectsUnderConfiguredLeaseWithoutPodLabel(t *testing.T) {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "agent-0", Namespace: "vorp-agent"}}
	cs := fake.NewSimpleClientset(pod)
	cfg := LeaseConfig{
		LeaseDuration: time.Second, RenewDeadline: 800 * time.Millisecond, RetryPeriod: 100 * time.Millisecond,
		PodLabelTimeout: time.Second, LabelReconcileInterval: 20 * time.Millisecond,
		LeaseName: "agent-writer", DisablePodLabel: true,
	}
	m := NewLeaseManager(cs, "vorp-agent", "agent-0", cfg, testLogger())
	started := make(chan struct{}, 1)
	m.RunWhenLeader("writer", func(ctx context.Context) {
		started <- struct{}{}
		<-ctx.Done()
	})

	ctx, cancel := context.WithCancel(context.Background())
	go m.Start(ctx)
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("consumer did not start under the configured lease")
	}
	// Give the disabled reconciler several of its would-be ticks.
	time.Sleep(100 * time.Millisecond)
	cancel()
	m.Stop()

	_, err := cs.CoordinationV1().Leases("vorp-agent").Get(context.Background(), "agent-writer", metav1.GetOptions{})
	require.NoError(t, err, "election must use the configured Lease")
	_, err = cs.CoordinationV1().Leases("vorp-agent").Get(context.Background(), DefaultLeaseName, metav1.GetOptions{})
	assert.True(t, apierrors.IsNotFound(err), "the Scout server Lease must not be touched")
	patches, _ := countPatches(cs)
	assert.Zero(t, patches, "DisablePodLabel must suppress every pod label PATCH")
}

// The vorp-agent chart creates the writer Lease empty and grants only
// get/update on it; election must work without ever creating the Lease.
func TestElectionAcquiresChartOwnedLeaseWithoutCreate(t *testing.T) {
	lease := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: "agent-writer", Namespace: "vorp-agent"}}
	cs := fake.NewSimpleClientset(lease)
	cs.PrependReactor("create", "leases", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(coordinationv1.Resource("leases"), "agent-writer", nil)
	})
	m, started := newAgentWriterManager(cs, "agent-0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Start(ctx)
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("an empty chart-owned Lease was not acquired with get/update only")
	}
}

// Mutual exclusion between candidates rests on the API server's
// resourceVersion check, which the fake tracker does not enforce; it takes
// a real cluster to prove, not this test.

func newAgentWriterManager(cs *fake.Clientset, identity string) (*LeaseManager, <-chan struct{}) {
	started := make(chan struct{}, 1)
	m := NewLeaseManager(cs, "vorp-agent", identity, LeaseConfig{
		LeaseDuration: 2 * time.Second, RenewDeadline: 1500 * time.Millisecond, RetryPeriod: 100 * time.Millisecond,
		LeaseName: "agent-writer", DisablePodLabel: true,
	}, testLogger())
	m.RunWhenLeader("writer", func(ctx context.Context) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-ctx.Done()
	})
	return m, started
}

func TestPatchPodLabelIsNoOpWhenDisabled(t *testing.T) {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "agent-0", Namespace: "vorp-agent"}}
	cs := fake.NewSimpleClientset(pod)
	m := &LeaseManager{
		clientset: cs, namespace: "vorp-agent", identity: "agent-0", logger: testLogger(),
		config: LeaseConfig{PodLabelTimeout: time.Second, DisablePodLabel: true},
	}
	m.patchPodLabel(context.Background(), true)
	m.patchPodLabel(context.Background(), false)
	patches, _ := countPatches(cs)
	assert.Zero(t, patches)
}
