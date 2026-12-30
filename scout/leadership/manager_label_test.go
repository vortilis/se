// manager_label_test.go tests the leader label the LeaseManager keeps on its
// pod: the patches that set and remove it, a failed patch that is only logged,
// and the periodic reconciler that repairs a stale label.
package leadership

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

func TestPatchPodLabel_SetsLeaderLabel(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "scout-pod",
			Namespace: "default",
		},
	}
	cs := fake.NewSimpleClientset(pod)
	log := testLogger()

	m := &LeaseManager{
		clientset: cs,
		namespace: "default",
		identity:  "scout-pod",
		config:    LeaseConfig{PodLabelTimeout: 3 * time.Second},
		logger:    log,
	}

	ctx := context.Background()
	m.patchPodLabel(ctx, true)

	// Verify the PATCH action was recorded with correct JSON
	actions := cs.Actions()
	require.NotEmpty(t, actions)

	var patchAction k8stesting.PatchAction
	found := false
	for _, a := range actions {
		if pa, ok := a.(k8stesting.PatchAction); ok {
			patchAction = pa
			found = true
			break
		}
	}
	require.True(t, found, "expected a PATCH action")

	patchBytes := patchAction.GetPatch()
	assert.JSONEq(t, `{"metadata":{"labels":{"scout-role":"leader"}}}`, string(patchBytes))
	assert.Equal(t, "scout-pod", patchAction.GetName())
}

func TestPatchPodLabel_RemovesLabel(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "scout-pod",
			Namespace: "default",
			Labels:    map[string]string{"scout-role": "leader"},
		},
	}
	cs := fake.NewSimpleClientset(pod)
	log := testLogger()

	m := &LeaseManager{
		clientset: cs,
		namespace: "default",
		identity:  "scout-pod",
		config:    LeaseConfig{PodLabelTimeout: 3 * time.Second},
		logger:    log,
	}

	ctx := context.Background()
	m.patchPodLabel(ctx, false)

	actions := cs.Actions()
	var patchAction k8stesting.PatchAction
	found := false
	for _, a := range actions {
		if pa, ok := a.(k8stesting.PatchAction); ok {
			patchAction = pa
			found = true
			break
		}
	}
	require.True(t, found, "expected a PATCH action")

	// JSON null removes the key in merge patch
	patchBytes := patchAction.GetPatch()
	assert.JSONEq(t, `{"metadata":{"labels":{"scout-role":null}}}`, string(patchBytes))
}

// A failed patch is a warning and nothing more: the reconciler repeats it.
func TestPatchPodLabel_ErrorLogsWarning(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("patch", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, assert.AnError
	})
	path := filepath.Join(t.TempDir(), "scout.log")
	log, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelInfo, Format: "json", Output: path})
	require.NoError(t, err)
	defer func() { _ = log.Close() }()

	m := &LeaseManager{
		clientset: cs,
		namespace: "default",
		identity:  "scout-pod",
		config:    LeaseConfig{PodLabelTimeout: 3 * time.Second},
		logger:    log,
	}
	m.patchPodLabel(context.Background(), true)

	lines, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(lines), `"level":"warning"`)
	assert.Contains(t, string(lines), "pod label patch failed (set=true): "+assert.AnError.Error())
}

// countPatches returns the number of PATCH actions recorded on the fake
// clientset, and the JSON of the most recent patch (or "" if none).
// Helper for reconciler tests below.
func countPatches(cs *fake.Clientset) (int, string) {
	n := 0
	last := ""
	for _, a := range cs.Actions() {
		if pa, ok := a.(k8stesting.PatchAction); ok {
			n++
			last = string(pa.GetPatch())
		}
	}
	return n, last
}

// TestRunLabelReconciler_FixesStaleLabel verifies that when isLeader=false
// the reconciler periodically issues "remove label" patches. This is the
// core self-healing behavior: even if the event-driven
// onStoppedLeading PATCH silently failed, the reconciler re-asserts the
// correct state on its next tick.
func TestRunLabelReconciler_FixesStaleLabel(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "scout-pod",
			Namespace: "default",
			Labels:    map[string]string{"scout-role": "leader"}, // stale!
		},
	}
	cs := fake.NewSimpleClientset(pod)
	log := testLogger()

	m := &LeaseManager{
		clientset: cs,
		namespace: "default",
		identity:  "scout-pod",
		config: LeaseConfig{
			PodLabelTimeout:        3 * time.Second,
			LabelReconcileInterval: 20 * time.Millisecond,
		},
		logger: log,
	}
	// isLeader = false (zero value) — reconciler should remove the label.

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		m.runLabelReconciler(ctx)
		close(done)
	}()

	// Wait for at least one tick to fire.
	require.Eventually(t, func() bool {
		n, _ := countPatches(cs)
		return n >= 1
	}, time.Second, 5*time.Millisecond, "reconciler should issue at least one PATCH")

	_, lastPatch := countPatches(cs)
	assert.JSONEq(t, `{"metadata":{"labels":{"scout-role":null}}}`, lastPatch,
		"reconciler should issue REMOVE patch when isLeader=false")

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reconciler did not exit after ctx cancel")
	}
}

// TestRunLabelReconciler_FixesMissingLabel verifies that when isLeader=true
// the reconciler issues "set label" patches. Mirror case of stale-label
// healing — covers the scenario where onStartedLeading PATCH failed.
func TestRunLabelReconciler_FixesMissingLabel(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "scout-pod",
			Namespace: "default",
			// No scout-role label — leader pod missing its label.
		},
	}
	cs := fake.NewSimpleClientset(pod)
	log := testLogger()

	m := &LeaseManager{
		clientset: cs,
		namespace: "default",
		identity:  "scout-pod",
		config: LeaseConfig{
			PodLabelTimeout:        3 * time.Second,
			LabelReconcileInterval: 20 * time.Millisecond,
		},
		logger: log,
	}
	m.isLeader.Store(true) // we are the leader — label should be set

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		m.runLabelReconciler(ctx)
		close(done)
	}()

	require.Eventually(t, func() bool {
		n, _ := countPatches(cs)
		return n >= 1
	}, time.Second, 5*time.Millisecond, "reconciler should issue at least one PATCH")

	_, lastPatch := countPatches(cs)
	assert.JSONEq(t, `{"metadata":{"labels":{"scout-role":"leader"}}}`, lastPatch,
		"reconciler should issue SET patch when isLeader=true")

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reconciler did not exit after ctx cancel")
	}
}

// TestRunLabelReconciler_ReactsToIsLeaderChange verifies that the reconciler
// re-evaluates m.isLeader.Load() on every tick. Simulates a leadership
// transition observed mid-reconcile (which is exactly when transient PATCH
// failures cause stale labels in production).
func TestRunLabelReconciler_ReactsToIsLeaderChange(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "scout-pod",
			Namespace: "default",
		},
	}
	cs := fake.NewSimpleClientset(pod)
	log := testLogger()

	m := &LeaseManager{
		clientset: cs,
		namespace: "default",
		identity:  "scout-pod",
		config: LeaseConfig{
			PodLabelTimeout:        3 * time.Second,
			LabelReconcileInterval: 20 * time.Millisecond,
		},
		logger: log,
	}
	// Start as leader.
	m.isLeader.Store(true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go m.runLabelReconciler(ctx)

	// Wait for at least one SET patch.
	require.Eventually(t, func() bool {
		_, last := countPatches(cs)
		return last == `{"metadata":{"labels":{"scout-role":"leader"}}}`
	}, time.Second, 5*time.Millisecond, "expected SET patch while leader")

	// Snapshot count, then flip to non-leader.
	beforeFlip, _ := countPatches(cs)
	m.isLeader.Store(false)

	// Now expect a REMOVE patch on a subsequent tick.
	require.Eventually(t, func() bool {
		n, last := countPatches(cs)
		return n > beforeFlip && last == `{"metadata":{"labels":{"scout-role":null}}}`
	}, time.Second, 5*time.Millisecond, "expected REMOVE patch after isLeader flipped to false")
}

// TestRunLabelReconciler_StopsOnContextCancel verifies clean shutdown:
// reconciler must exit promptly when its context is cancelled, otherwise
// Stop() would hang.
func TestRunLabelReconciler_StopsOnContextCancel(t *testing.T) {
	cs := fake.NewSimpleClientset()
	log := testLogger()

	m := &LeaseManager{
		clientset: cs,
		namespace: "default",
		identity:  "scout-pod",
		config: LeaseConfig{
			PodLabelTimeout:        3 * time.Second,
			LabelReconcileInterval: 100 * time.Millisecond,
		},
		logger: log,
	}

	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		m.runLabelReconciler(ctx)
		close(done)
	}()

	// Let it run briefly so we exercise the select on ticker.C path
	// at least once, then cancel.
	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case <-done:
		// Expected: exited promptly after cancel.
	case <-time.After(time.Second):
		t.Fatal("runLabelReconciler did not exit within 1s of ctx cancel")
	}
}

// TestRunLabelReconciler_DisabledWhenIntervalZero verifies that an invalid
// interval (<=0) disables the reconciler instead of busy-looping. This is
// a defensive guard — leaderconfig clamps to the default, but a test or
// caller could construct LeaseConfig directly.
func TestRunLabelReconciler_DisabledWhenIntervalZero(t *testing.T) {
	cs := fake.NewSimpleClientset()
	log := testLogger()

	m := &LeaseManager{
		clientset: cs,
		namespace: "default",
		identity:  "scout-pod",
		config: LeaseConfig{
			PodLabelTimeout:        3 * time.Second,
			LabelReconcileInterval: 0, // disabled
		},
		logger: log,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		m.runLabelReconciler(ctx)
		close(done)
	}()

	// Should return immediately without ticking.
	select {
	case <-done:
		// Expected
	case <-time.After(500 * time.Millisecond):
		t.Fatal("runLabelReconciler should return immediately when interval<=0")
	}

	// And it should not have issued any PATCH.
	n, _ := countPatches(cs)
	assert.Equal(t, 0, n, "disabled reconciler must not issue PATCH calls")
}

// TestRunLabelReconciler_HandlesZeroPodLabelTimeout exercises the symmetric
// defensive guard for PodLabelTimeout<=0. The reconciler must NOT bail out
// via the disabled-guard (that's reserved for LabelReconcileInterval), and
// must continue ticking + recording PATCHes.
//
// Note: this is a smoke test, not a strict ctx-expiry test. The fake
// clientset's k8stesting.Action does not carry context, so we cannot
// observe whether the per-tick PATCH context was already-expired (which
// is what would happen in production without the clamp). The structural
// correctness of the clamp is obvious from the code; this test guards
// against regressions where someone routes PodLabelTimeout=0 into the
// disabled-guard branch or otherwise makes the reconciler exit early.
// Production paths can't hit PodLabelTimeout<=0 because leaderconfig clamps it.
func TestRunLabelReconciler_HandlesZeroPodLabelTimeout(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "scout-pod",
			Namespace: "default",
		},
	}
	cs := fake.NewSimpleClientset(pod)
	log := testLogger()

	m := &LeaseManager{
		clientset: cs,
		namespace: "default",
		identity:  "scout-pod",
		config: LeaseConfig{
			PodLabelTimeout:        0, // invalid — must be clamped, NOT disable the reconciler
			LabelReconcileInterval: 20 * time.Millisecond,
		},
		logger: log,
	}
	m.isLeader.Store(true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		m.runLabelReconciler(ctx)
		close(done)
	}()

	// Assert the reconciler keeps ticking (PATCHes recorded). The
	// LabelReconcileInterval is valid, so the disabled-guard must NOT
	// fire — that would be the regression.
	require.Eventually(t, func() bool {
		n, last := countPatches(cs)
		return n >= 2 && last == `{"metadata":{"labels":{"scout-role":"leader"}}}`
	}, time.Second, 5*time.Millisecond, "reconciler should continue patching despite zero PodLabelTimeout")

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reconciler did not exit after ctx cancel")
	}
}

// TestRunLabelReconciler_NegativePodLabelTimeout mirrors the zero-timeout
// case for negative values — same defensive clamp applies.
func TestRunLabelReconciler_NegativePodLabelTimeout(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "scout-pod", Namespace: "default"},
	}
	cs := fake.NewSimpleClientset(pod)
	log := testLogger()

	m := &LeaseManager{
		clientset: cs,
		namespace: "default",
		identity:  "scout-pod",
		config: LeaseConfig{
			PodLabelTimeout:        -1 * time.Second, // invalid
			LabelReconcileInterval: 20 * time.Millisecond,
		},
		logger: log,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		m.runLabelReconciler(ctx)
		close(done)
	}()

	require.Eventually(t, func() bool {
		n, _ := countPatches(cs)
		return n >= 1
	}, time.Second, 5*time.Millisecond, "reconciler should patch despite negative PodLabelTimeout")

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reconciler did not exit after ctx cancel")
	}
}

// TestRunLabelReconciler_SurvivesPatchErrors verifies that a failing PATCH
// (e.g. transient API error, what leaves a label stale) does
// not crash the reconciler. It must keep ticking and retrying.
func TestRunLabelReconciler_SurvivesPatchErrors(t *testing.T) {
	cs := fake.NewSimpleClientset()
	var attempts atomic.Int32
	cs.PrependReactor("patch", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		attempts.Add(1)
		return true, nil, assert.AnError // every PATCH fails
	})
	log := testLogger()

	m := &LeaseManager{
		clientset: cs,
		namespace: "default",
		identity:  "scout-pod",
		config: LeaseConfig{
			PodLabelTimeout:        3 * time.Second,
			LabelReconcileInterval: 20 * time.Millisecond,
		},
		logger: log,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		m.runLabelReconciler(ctx)
		close(done)
	}()

	// Wait for multiple failed attempts — proves the reconciler doesn't
	// give up after the first error (which is the whole point of having it).
	require.Eventually(t, func() bool {
		return attempts.Load() >= 3
	}, time.Second, 5*time.Millisecond, "reconciler should retry after failed PATCH")

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reconciler did not exit after ctx cancel")
	}
}
