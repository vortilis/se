// Package leadership provides leader election for singleton tasks in multi-replica
// deployments. It wraps client-go/tools/leaderelection with a single K8s Lease
// (the Scout server's "scout-leader" by default; the spoke remote agent elects
// its credential writer under its own name) and allows multiple consumers via
// RunWhenLeader. Consumer functions receive a context that is cancelled when
// leadership is lost and are restarted automatically when leadership is
// re-acquired.
//
// Not used in desktop/embedded mode (inClusterClientset == nil).
package leadership

import (
	"context"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// LeaseConfig mirrors leaderconfig.Config for decoupling.
type LeaseConfig struct {
	LeaseDuration   time.Duration
	RenewDeadline   time.Duration
	RetryPeriod     time.Duration
	PodLabelTimeout time.Duration // timeout for best-effort pod label PATCH (default: 3s)
	// LabelReconcileInterval is the period of the background reconciler that
	// re-asserts the "scout-role=leader" pod label to match the current
	// isLeader state. Self-heals stale labels left by transient PATCH
	// failures during leadership transitions. Idempotent.
	// Default: 10s.
	LabelReconcileInterval time.Duration
	// LeaseName selects the Lease object. Empty keeps the Scout server's
	// "scout-leader", so existing callers are unchanged.
	LeaseName string
	// DisablePodLabel turns off both the event-driven and the reconciled
	// "scout-role=leader" pod label. Only the Scout server's Envoy routing reads
	// that label; other holders (the spoke remote agent) have no pods/patch
	// permission and would log a failed PATCH on every transition.
	DisablePodLabel bool
	// WaitForPodReady keeps this process out of the election until its own pod
	// is Ready (a GET every RetryPeriod): a replica that does not take traffic
	// yet must not win a released Lease over one that does, or the leader route
	// has no endpoint until the new pod's readiness probe passes. Only the first
	// campaign waits. A GET that can never succeed (NotFound, Forbidden,
	// Unauthorized) joins the election anyway — the wait only improves the
	// choice, it must not leave the Lease without candidates; a transient
	// failure keeps waiting. Needs pods get; the Scout server only.
	WaitForPodReady bool
}

// DefaultLeaseName is the Scout server's Lease, used when LeaseName is empty.
const DefaultLeaseName = "scout-leader"

func (c LeaseConfig) leaseName() string {
	if c.LeaseName == "" {
		return DefaultLeaseName
	}
	return c.LeaseName
}

// LeaseManager manages leader election via K8s coordination.k8s.io/v1 Lease.
// Single lease per deployment (LeaseConfig.LeaseName), multiple consumers via RunWhenLeader.
// Not used in desktop/embedded mode (inClusterClientset == nil).
type LeaseManager struct {
	clientset kubernetes.Interface
	namespace string
	identity  string      // unique pod identity (POD_NAME or hostname)
	config    LeaseConfig // from leaderconfig (the hub's settings)
	logger    *logpkg.Logger
	isLeader  atomic.Bool    // lock-free leader status
	consumers []consumer     // registered RunWhenLeader callbacks
	mu        sync.Mutex     // protects consumers slice during registration
	wg        sync.WaitGroup // tracks running consumer goroutines

	// callbackMu orders client-go's OnStartedLeading (its own goroutine) and
	// OnStoppedLeading of one election round (see onStartedLeading).
	callbackMu sync.Mutex

	// runMu protects the run state: done (closed when Start returns),
	// runCancel (ends the running Start's election; nil when none runs) and
	// steppedDown (StepDown was called: no campaign any more).
	runMu       sync.Mutex
	done        chan struct{}
	runCancel   context.CancelFunc
	steppedDown bool

	// epochMu protects the leadership epoch published to private singleton
	// services. The context is replaced on every acquisition and cancelled
	// before the manager exposes follower state.
	epochMu     sync.RWMutex
	epoch       string
	epochCtx    context.Context
	epochCancel context.CancelFunc
}

// consumer represents a singleton task registered via RunWhenLeader.
type consumer struct {
	name   string
	fn     func(ctx context.Context)
	cancel context.CancelFunc // non-nil when running (leadership held)
}

// NewLeaseManager creates a new LeaseManager. If identity is empty, falls back
// to os.Hostname() with a warning log.
func NewLeaseManager(clientset kubernetes.Interface, namespace, identity string, cfg LeaseConfig, log *logpkg.Logger) *LeaseManager {
	if identity == "" {
		hostname, _ := os.Hostname()
		identity = hostname
		log.TypedWarnf(logpkg.LogTypeSystem, "LeaseManager: POD_NAME not set, using hostname %q", hostname)
	}

	log.TypedInfof(logpkg.LogTypeSystem, "LeaseManager: identity=%s, namespace=%s", identity, namespace)

	return &LeaseManager{
		clientset: clientset,
		namespace: namespace,
		identity:  identity,
		config:    cfg,
		logger:    log,
		done:      make(chan struct{}),
	}
}

// RunWhenLeader registers a consumer function that runs only when this instance
// is the leader. Must be called BEFORE Start(). The function receives a context
// that is cancelled when leadership is lost. If leadership is re-acquired, the
// function is restarted with a fresh context.
func (m *LeaseManager) RunWhenLeader(name string, fn func(ctx context.Context)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.consumers = append(m.consumers, consumer{name: name, fn: fn})
}

// IsLeader returns true if this instance currently holds the lease (lock-free).
func (m *LeaseManager) IsLeader() bool {
	return m.isLeader.Load()
}

// Identity returns the unique pod identity (POD_NAME or hostname).
// Used by LeaderUnaryInterceptor/LeaderStreamInterceptor to populate
// the x-scout-leader trailer on rejection.
func (m *LeaseManager) Identity() string { return m.identity }

// CurrentEpoch returns the opaque identity and cancellation context for the
// current leadership tenure. Callers must reject work when ok is false. The
// returned context is cancelled as soon as this process loses leadership.
func (m *LeaseManager) CurrentEpoch() (epoch string, ctx context.Context, ok bool) {
	if m == nil || !m.isLeader.Load() {
		return "", nil, false
	}
	m.epochMu.RLock()
	defer m.epochMu.RUnlock()
	if m.epoch == "" || m.epochCtx == nil || m.epochCtx.Err() != nil {
		return "", nil, false
	}
	return m.epoch, m.epochCtx, true
}

// Start runs the leader election loop. Blocks until ctx is cancelled.
// Each iteration creates a fresh LeaderElector (le.Run is single-use).
// After leadership loss, waits for all consumer goroutines to finish before
// re-entering election.
//
// In parallel with the election loop, a label-reconciler goroutine runs every
// LabelReconcileInterval and re-asserts the "scout-role=leader" pod label to
// match isLeader. This self-heals stale labels left by transient PATCH
// failures. The reconciler uses a separate WaitGroup (not m.wg)
// because m.wg is awaited per-cycle inside the election loop after each
// leadership loss; the reconciler must live for the entire Start() lifetime.
//
// StepDown ends Start for good (also before it runs); with WaitForPodReady the
// first campaign waits for this pod to be Ready.
func (m *LeaseManager) Start(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	m.runMu.Lock()
	done := make(chan struct{})
	m.done = done
	if m.steppedDown {
		m.runMu.Unlock()
		close(done)
		return
	}
	m.runCancel = cancel
	m.runMu.Unlock()
	defer func() {
		m.runMu.Lock()
		m.runCancel = nil
		m.runMu.Unlock()
		close(done)
	}()

	// Start the label reconciler in parallel with the election loop.
	// Tracked via a local WaitGroup so the per-cycle m.wg.Wait() inside the
	// election loop doesn't block on it.
	var reconcilerWG sync.WaitGroup
	reconcilerWG.Add(1)
	go func() {
		defer reconcilerWG.Done()
		m.runLabelReconciler(ctx)
	}()
	defer reconcilerWG.Wait()

	if !m.waitUntilPodReady(ctx) {
		return
	}
	for {
		// Per-iteration channel: closed by OnStartedLeading (after wg.Add)
		// or by OnStoppedLeading (if acquire fails and OnStartedLeading never fires).
		// This ensures wg.Wait() is not called before wg.Add has been called.
		consumersReady := make(chan struct{})
		readyClosed := &atomic.Bool{} // prevent double-close

		le, err := m.newElector(consumersReady, readyClosed)
		if err != nil {
			m.logWarn("failed to create elector: %v", err)
			// Wait RetryPeriod before retrying (bounded, from config)
			select {
			case <-ctx.Done():
				return
			case <-time.After(m.config.RetryPeriod):
				continue
			}
		}
		le.Run(ctx) // blocks until leadership lost or ctx cancelled

		// Wait for consumersReady to be closed before calling wg.Wait().
		// This guarantees OnStartedLeading has finished calling wg.Add for all
		// consumer goroutines. Without this, wg.Wait() could see counter=0 and
		// return immediately if the Go scheduler hasn't run OnStartedLeading yet.
		// OnStoppedLeading also closes this channel (if not already closed),
		// handling the case where acquire() failed and OnStartedLeading never fired.
		select {
		case <-consumersReady:
		case <-ctx.Done():
		}

		// Wait for all consumer goroutines to finish before re-entering election.
		// This prevents overlap: old consumer still running while new one starts.
		m.wg.Wait()

		// If ctx is done, exit the loop
		if ctx.Err() != nil {
			m.logInfo("stopped")
			return
		}
		// Leadership lost, retry acquisition
		m.logInfo("re-entering leader election")
	}
}

// Stop waits for the Start() goroutine to exit (same pattern as LicenseValidator.Stop).
func (m *LeaseManager) Stop() {
	m.runMu.Lock()
	done := m.done
	m.runMu.Unlock()
	<-done
}

// StepDown takes this process out of the election for good: a held Lease is
// released at once (ReleaseOnCancel), the pod label is removed, and Start does
// not campaign again — nor at all, when it has not run yet. It is the first
// step of a replica's shutdown, while it still serves: the other replicas take
// the Lease at their next retry (1–2.2 RetryPeriods with client-go's jitter)
// instead of after the process ends. It waits up to LeaseDuration (by then an
// unreleased Lease has expired anyway) for Start to return, which waits for the
// leader-only consumers, and reports whether it did. Idempotent; safe without
// Start.
func (m *LeaseManager) StepDown() bool {
	m.runMu.Lock()
	first := !m.steppedDown
	m.steppedDown = true
	cancel, done := m.runCancel, m.done
	m.runMu.Unlock()
	if cancel == nil {
		return true
	}
	if first {
		if m.isLeader.Load() {
			m.logInfo("stepping down: releasing the lease, leaving the election")
		} else {
			m.logInfo("stepping down: leaving the election (not the leader)")
		}
	}
	cancel()
	timer := time.NewTimer(m.config.LeaseDuration)
	defer timer.Stop()
	select {
	case <-done:
		if first {
			m.logInfo("stepped down")
		}
		return true
	case <-timer.C:
		m.logWarn("stepping down: the election did not end within %v", m.config.LeaseDuration)
		return false
	}
}

// waitUntilPodReady blocks until this pod is Ready (LeaseConfig.WaitForPodReady),
// polling every RetryPeriod. False only when ctx ended first. A GET that can
// never succeed (no such pod — the identity is not the pod's name — or no
// permission) joins the election at once; a transient failure (timeout,
// throttling, a server error) keeps waiting: while the API server fails, the
// Lease cannot be taken anyway.
func (m *LeaseManager) waitUntilPodReady(ctx context.Context) bool {
	if !m.config.WaitForPodReady {
		return true
	}
	interval := m.config.RetryPeriod
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	waiting, warned := false, false
	for {
		ready, err := m.podReady(ctx)
		switch {
		case err != nil && ctx.Err() != nil:
		case err != nil && isPermanentGetError(err):
			m.logWarn("cannot read this pod's readiness, joining the election: %v", err)
			return true
		case err != nil:
			if !warned {
				m.logWarn("cannot read this pod's readiness yet, still waiting before joining the election: %v", err)
				warned, waiting = true, true
			}
		case ready:
			if waiting {
				m.logInfo("this pod is Ready, joining the election")
			}
			return true
		case !waiting:
			m.logInfo("waiting for this pod to be Ready before joining the election")
			waiting = true
		}
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
	}
}

// isPermanentGetError reports a GET failure that retrying does not fix.
func isPermanentGetError(err error) bool {
	return apierrors.IsNotFound(err) || apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err)
}

// podReady reports this pod's Ready condition, read with PodLabelTimeout.
func (m *LeaseManager) podReady(ctx context.Context) (bool, error) {
	timeout := m.config.PodLabelTimeout
	if timeout <= 0 {
		timeout = reconcilerFallbackTimeout
	}
	getCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	pod, err := m.clientset.CoreV1().Pods(m.namespace).Get(getCtx, m.identity, metav1.GetOptions{})
	if err != nil {
		return false, err
	}
	for _, condition := range pod.Status.Conditions {
		if condition.Type == corev1.PodReady {
			return condition.Status == corev1.ConditionTrue, nil
		}
	}
	return false, nil
}

// onStartedLeading is called by client-go when this instance acquires the lease.
// Starts all registered consumers with derived contexts.
//
// client-go runs it in a goroutine of its own, so it can come after
// onStoppedLeading of the same round: the election context was cancelled right
// after the acquire (StepDown, shutdown), the Lease released and the round
// ended. callbackMu orders the two callbacks, and a round whose
// consumersReady is already closed at entry — only onStoppedLeading closes it
// before this callback — or whose context has ended does not lead: a late
// start would leave isLeader true on a replica that holds no Lease, and start
// consumers nobody waits for.
func (m *LeaseManager) onStartedLeading(ctx context.Context, consumersReady chan struct{}, readyClosed *atomic.Bool) {
	m.callbackMu.Lock()
	if readyClosed.Load() || ctx.Err() != nil {
		m.callbackMu.Unlock()
		if readyClosed.CompareAndSwap(false, true) {
			close(consumersReady)
		}
		return
	}
	m.startLeading(ctx)
	if readyClosed.CompareAndSwap(false, true) {
		close(consumersReady)
	}
	m.callbackMu.Unlock()
	// Set pod label for Envoy routing (best-effort; outside the lock, so a slow
	// PATCH does not hold a concurrent onStoppedLeading back; a label set after
	// that removed it is healed by the reconciler).
	m.patchPodLabel(ctx, true)
}

// startLeading publishes the new epoch and leader state and starts every
// consumer (wg.Add before the caller closes consumersReady). CALLER holds
// callbackMu.
func (m *LeaseManager) startLeading(ctx context.Context) {
	epochCtx, epochCancel := context.WithCancel(ctx)
	m.epochMu.Lock()
	if m.epochCancel != nil {
		m.epochCancel()
	}
	m.epoch = uuid.NewString()
	m.epochCtx = epochCtx
	m.epochCancel = epochCancel
	m.epochMu.Unlock()
	m.isLeader.Store(true)
	m.logInfo("became leader")
	// Start all consumers with derived contexts
	m.mu.Lock()
	for i := range m.consumers {
		consumerCtx, cancel := context.WithCancel(ctx)
		m.consumers[i].cancel = cancel
		m.wg.Add(1)
		go func(c consumer) {
			defer m.wg.Done()
			defer func() {
				if r := recover(); r != nil {
					m.logError("consumer %q panicked: %v", c.name, r)
					return
				}
				m.logInfo("consumer %q stopped", c.name)
			}()
			c.fn(consumerCtx)
		}(m.consumers[i])
		m.logInfo("started consumer %q", m.consumers[i].name)
	}
	m.mu.Unlock()
	// The caller then closes consumersReady: every wg.Add is done, and the
	// Start() loop waits on it before calling wg.Wait().
}

// onStoppedLeading is called by client-go when leadership is lost or le.Run exits.
// Cancels all consumer contexts. Also fires when acquire() fails (OnStartedLeading
// was never called), so nil checks on cancel funcs are essential. Runs under
// callbackMu and closes consumersReady before releasing it: a late
// onStartedLeading of this round then sees the round ended.
func (m *LeaseManager) onStoppedLeading(consumersReady chan struct{}, readyClosed *atomic.Bool) {
	m.callbackMu.Lock()
	defer m.callbackMu.Unlock()
	wasLeader := m.isLeader.Swap(false)
	m.epochMu.Lock()
	if m.epochCancel != nil {
		m.epochCancel()
	}
	m.epoch = ""
	m.epochCtx = nil
	m.epochCancel = nil
	m.epochMu.Unlock()
	if wasLeader {
		m.logInfo("lost leadership")
	}
	// Remove pod label BEFORE cancelling consumers (Envoy sees change ASAP).
	// Leadership ctx is already cancelled at this point, so use background ctx with timeout.
	patchCtx, patchCancel := context.WithTimeout(context.Background(), m.config.PodLabelTimeout)
	defer patchCancel()
	m.patchPodLabel(patchCtx, false)
	// Cancel all consumer contexts
	m.mu.Lock()
	for i := range m.consumers {
		if m.consumers[i].cancel != nil {
			m.consumers[i].cancel()
			m.consumers[i].cancel = nil
		}
	}
	m.mu.Unlock()
	// Close consumersReady if OnStartedLeading never fired (acquire failed).
	// This unblocks the Start() loop's select so it can proceed to wg.Wait()
	// (which will return immediately since no consumers were started).
	if readyClosed.CompareAndSwap(false, true) {
		close(consumersReady)
	}
}

// onNewLeader is called by client-go when a new leader is observed.
// Logs only when the leader is a different pod.
func (m *LeaseManager) onNewLeader(identity string) {
	if identity != m.identity {
		m.logInfo("leader is %s", identity)
	}
}

// newElector creates a new LeaderElector with the current config.
// Must be called per iteration since le.Run() is single-use.
func (m *LeaseManager) newElector(consumersReady chan struct{}, readyClosed *atomic.Bool) (*leaderelection.LeaderElector, error) {
	lock := &resourcelock.LeaseLock{
		LeaseMeta: metav1.ObjectMeta{
			Name:      m.config.leaseName(),
			Namespace: m.namespace,
		},
		Client: m.clientset.CoordinationV1(),
		LockConfig: resourcelock.ResourceLockConfig{
			Identity: m.identity,
		},
	}

	return leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
		Lock:            lock,
		LeaseDuration:   m.config.LeaseDuration,
		RenewDeadline:   m.config.RenewDeadline,
		RetryPeriod:     m.config.RetryPeriod,
		ReleaseOnCancel: true, // release lease on shutdown for fast failover
		Name:            m.config.leaseName(),
		Callbacks: leaderelection.LeaderCallbacks{
			OnStartedLeading: func(ctx context.Context) { m.onStartedLeading(ctx, consumersReady, readyClosed) },
			OnStoppedLeading: func() { m.onStoppedLeading(consumersReady, readyClosed) },
			OnNewLeader:      m.onNewLeader,
		},
	})
}

// Hardcoded JSON merge patches for pod label operations.
// patchSetLeader adds "scout-role=leader" label; patchRemoveLeader removes it (JSON null = delete key).
var (
	patchSetLeader    = []byte(`{"metadata":{"labels":{"scout-role":"leader"}}}`)
	patchRemoveLeader = []byte(`{"metadata":{"labels":{"scout-role":null}}}`)
)

// reconcilerFallbackTimeout is used by runLabelReconciler when the configured
// PodLabelTimeout is <=0 (defensive against callers that construct LeaseConfig
// directly and bypass leaderconfig's clamping). Matches the default in
// leaderconfig.Default() — kept in sync intentionally.
const reconcilerFallbackTimeout = 3 * time.Second

// runLabelReconciler periodically re-asserts the "scout-role=leader" label
// to match the current isLeader state. This self-heals stale labels caused
// by transient PATCH failures in the event-driven path (onStartedLeading /
// onStoppedLeading), which is best-effort with no retry.
//
// Behavior:
//   - Every LabelReconcileInterval, calls patchPodLabel(reconCtx, isLeader.Load())
//     with a fresh timeout-bounded context (PodLabelTimeout).
//   - PATCH is idempotent — same JSON as the event-driven path, so steady-state
//     reconciles are no-ops at the K8s API server (server-side compare).
//   - Exits cleanly on ctx.Done().
//
// Defensive guards:
//   - Skipped entirely if LabelReconcileInterval <= 0.
//   - PodLabelTimeout <= 0 falls back to reconcilerFallbackTimeout so we don't
//     spam warnings with already-expired contexts every tick. Both guards
//     protect against a LeaseConfig that did not come from leaderconfig.
func (m *LeaseManager) runLabelReconciler(ctx context.Context) {
	if m.config.DisablePodLabel {
		return
	}
	if m.config.LabelReconcileInterval <= 0 {
		m.logWarn("label reconciler disabled (LabelReconcileInterval=%v)", m.config.LabelReconcileInterval)
		return
	}
	// Resolve effective per-tick PATCH timeout once at start. context.WithTimeout
	// with a non-positive duration returns an already-expired context, which
	// would make every reconcile PATCH fail before reaching the API server.
	patchTimeout := m.config.PodLabelTimeout
	if patchTimeout <= 0 {
		m.logWarn("PodLabelTimeout=%v invalid, falling back to %v for reconciler", patchTimeout, reconcilerFallbackTimeout)
		patchTimeout = reconcilerFallbackTimeout
	}
	m.logInfo("label reconciler started (interval=%v, patch_timeout=%v)", m.config.LabelReconcileInterval, patchTimeout)
	ticker := time.NewTicker(m.config.LabelReconcileInterval)
	defer ticker.Stop()
	defer m.logInfo("label reconciler stopped")

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// Bound each PATCH by patchTimeout so a stuck API server
			// can't pile up reconciler goroutines (this one is sequential
			// per tick, but still — defensive).
			patchCtx, cancel := context.WithTimeout(context.Background(), patchTimeout)
			m.patchPodLabel(patchCtx, m.isLeader.Load())
			cancel()
		}
	}
}

// patchPodLabel sets or removes the "scout-role=leader" label on this pod.
// Best-effort: errors are logged as warnings and not propagated.
// Used by onStartedLeading (set=true) and onStoppedLeading (set=false) for Envoy routing.
// A no-op when LeaseConfig.DisablePodLabel is set.
func (m *LeaseManager) patchPodLabel(ctx context.Context, set bool) {
	if m.config.DisablePodLabel {
		return
	}
	patch := patchRemoveLeader
	if set {
		patch = patchSetLeader
	}
	_, err := m.clientset.CoreV1().Pods(m.namespace).Patch(
		ctx, m.identity, types.MergePatchType, patch, metav1.PatchOptions{})
	if err != nil {
		m.logWarn("pod label patch failed (set=%v): %v", set, err)
	}
}

// Private logging helpers wrapping TypedInfof/TypedWarnf/TypedErrorf with LogTypeSystem.
func (m *LeaseManager) logInfo(format string, args ...interface{}) {
	m.logger.TypedInfof(logpkg.LogTypeSystem, "LeaseManager: "+format, args...)
}
func (m *LeaseManager) logWarn(format string, args ...interface{}) {
	m.logger.TypedWarnf(logpkg.LogTypeSystem, "LeaseManager: "+format, args...)
}
func (m *LeaseManager) logError(format string, args ...interface{}) {
	m.logger.TypedErrorf(logpkg.LogTypeSystem, "LeaseManager: "+format, args...)
}
