// visibility.go wires the cluster visibility policy into a
// Scout process of VorPilot Server.
//
// ENABLEMENT. The policy Store, the
// access gate and the closure dispatcher exist wherever the catalog can: an
// OIDC guard (oidcCfg != nil), not embedded, and an in-cluster
// clientset to read the Secret with — on main Scout (every replica, leader or
// not) and on scout-pf. Agent enrollment is not required: the policy governs
// kubeconfig clusters as well. Desktop never gets here (Extension.Prepare):
// ClusterManager has no gate and it behaves as the core; Server CE is the core.
//
// WIRING (clusterVisibilityApplies → newClusterVisibilityStore →
// wireClusterVisibility):
//   - Store: Secret scout-cluster-visibility in POD_NAMESPACE, read with Get +
//     Watch (fieldSelector metadata.name), retry and write timeout from
//     SCOUT_CLUSTER_VISIBILITY_* (visibilityconfig, loaded by Prepare);
//   - the catalog viewers decide by policy (catalogVisibility, agents.go), and
//     the catalog of EVERY main replica receives the initial snapshot and
//     every change (a follower becomes leader with the current policy);
//   - the access gate on ClusterManager (main and scout-pf);
//   - the dispatcher decides admin for exec / PF creators from the groups the
//     core records with each session (the guard's admin groups);
//   - main only: ClusterVisibilityService is registered on every main Scout
//     (FailedPrecondition without a backend), the backend and the
//     RemoveAgentRegistration hook only when enabled.
//
// LIFECYCLE. clusterVisibilityRuntime runs Store.Run and the dispatcher
// (dispatch.go) from Start (before leadership and the gRPC server) to Stop
// (right after leadership). The exec / PF close tail is bounded by
// SCOUT_AGENT_CREDENTIAL_SESSION_CLOSE_TIMEOUT. The agent credential lifecycle
// installs it on the SessionManager with enrollment; wireClusterVisibility
// installs the same value, so the configured bound applies without enrollment
// too (the SessionManager otherwise keeps the built-in 5s default).
package hub

import (
	"context"
	"fmt"
	"sync"
	"time"

	k8sclient "k8s.io/client-go/kubernetes"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/rpc"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/enterprise/visibilityconfig"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// clusterVisibilityApplies is the enablement predicate. The tunnel-gateway
// role never builds an App; it is excluded explicitly so a future wiring
// change cannot start a Store there.
func clusterVisibilityApplies(cfg *config.Config, oidcCfg *oidcconfig.Config, inCluster k8sclient.Interface) bool {
	return cfg != nil && oidcCfg != nil && inCluster != nil &&
		!cfg.Embedded && !agentconfig.IsTunnelGatewayRole(cfg)
}

// newClusterVisibilityStore builds the pod's policy Store with the loaded
// settings when visibility applies (oidcCfg: the guard's, nil without one),
// nil otherwise. Nothing is started.
func newClusterVisibilityStore(deps hubPrepareDeps, oidcCfg *oidcconfig.Config, settings visibilityconfig.Config) (*visibility.Store, error) {
	if !clusterVisibilityApplies(deps.Config, oidcCfg, deps.InCluster) {
		return nil, nil
	}
	log := deps.Log
	store, err := visibility.NewStore(deps.InCluster, deps.PodNamespace, visibility.Options{
		WatchRetryMin: settings.WatchRetryMin,
		WatchRetryMax: settings.WatchRetryMax,
		WriteTimeout:  settings.WriteTimeout,
		Logger:        log,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize cluster visibility store: %w", err)
	}
	log.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
		"namespace":       deps.PodNamespace,
		"secret":          visibility.SecretName,
		"watch_retry_min": settings.WatchRetryMin.String(),
		"watch_retry_max": settings.WatchRetryMax.String(),
		"write_timeout":   settings.WriteTimeout.String(),
	}).Info("Cluster visibility policy enabled (non-admins are refused until it loads)")
	return store, nil
}

// wireClusterVisibility registers the admin service (main only, always) and,
// when the Store exists, installs the gate, the admin backend, the Remove hook
// and builds the runtime with the dispatcher (which decides sessions' admin
// from their owners' groups). nil runtime = not enabled.
func wireClusterVisibility(w wiring, store *visibility.Store) (*clusterVisibilityRuntime, error) {
	if w.Config.IsMainRole() {
		if err := registerClusterVisibilityService(w, store); err != nil {
			return nil, err
		}
	}
	if store == nil {
		return nil, nil
	}
	callerIdentity := catalog.OIDCIdentity(w.OIDC)
	w.Sessions.ConfigureCredentialSessionCloseTimeout(w.Agents.Enrollment.CredentialSessionCloseTimeout)
	w.ClusterManager.SetAccessGate(newVisibilityAccessGate(store, callerIdentity))
	if w.AgentAdmin != nil {
		if err := w.AgentAdmin.SetVisibilityRemover(store, w.Hub.visibility.WriteTimeout); err != nil {
			return nil, fmt.Errorf("install cluster visibility remove hook: %w", err)
		}
	}
	parts := dispatcherParts{
		source:   store,
		streams:  w.StreamGate,
		sessions: sessionClosers{execs: w.Sessions, portForwards: w.RemotePortForwards},
		keys:     clusterKeys{w.ClusterManager}, // AccessKey is nil-receiver safe
		log:      w.Log,
	}
	parts.access = &accessEnforcer{
		source: store, ledger: w.UserSessions, streams: w.StreamGate, sessions: parts.sessions,
		isAdmin: w.OIDC.IsAdminGroups, leads: func() bool { return w.LeaseManager != nil && w.LeaseManager.IsLeader() },
		log: w.Log, now: time.Now,
	}
	if w.HubAdmin != nil {
		w.HubAdmin.SetAccess(store, parts.access.apply)
	}
	if w.Catalog != nil { // never a typed nil in the interface
		parts.catalog = w.Catalog
	}
	// Sessions are closed by their owners' groups with the guard's admin
	// groups, the decision the StreamGate takes for streams.
	dispatcher := newVisibilityDispatcher(parts, w.OIDC.IsAdminGroups)
	return newClusterVisibilityRuntime(store, dispatcher), nil
}

// registerClusterVisibilityService registers the admin API on main Scout. The
// backend (Store + catalog) is installed only when both exist; without it the
// service answers FailedPrecondition to everyone.
func registerClusterVisibilityService(w wiring, store *visibility.Store) error {
	svc, err := rpc.NewClusterVisibilityService(w.OIDC, w.Log)
	if err != nil {
		return err
	}
	if store != nil && w.Catalog != nil {
		svc.SetBackend(store, w.Catalog)
	}
	if err := w.Registrar.RegisterService(&sescoutv1.ClusterVisibilityService_ServiceDesc, svc); err != nil {
		return fmt.Errorf("register cluster visibility service: %w", err)
	}
	return nil
}

// policyStore is the slice of *visibility.Store the runtime drives.
type policyStore interface {
	policySource
	Run(ctx context.Context)
	FirstRead() <-chan struct{}
}

// policyReadWait bounds how long a starting process waits for the first read
// of the policy before it opens its port, counted from the start of the reads.
// Past it the process serves, and the stream gate answers "not ready yet" until
// the read (oidc/access.go). A variable for the tests.
var policyReadWait = 10 * time.Second

// clusterVisibilityRuntime owns the two goroutines of the policy on a pod:
// the Store's Get + Watch (fieldSelector metadata.name) loop and the
// dispatcher. Nil-safe.
type clusterVisibilityRuntime struct {
	store      policyStore
	dispatcher *visibilityDispatcher

	mu      sync.Mutex
	started bool // guarded by mu
	stopped bool // guarded by mu; no Start after Stop
	cancel  context.CancelFunc
	done    chan struct{} // closed when both goroutines returned
}

func newClusterVisibilityRuntime(store policyStore, dispatcher *visibilityDispatcher) *clusterVisibilityRuntime {
	return &clusterVisibilityRuntime{store: store, dispatcher: dispatcher, done: make(chan struct{})}
}

// Start runs the Store and the dispatcher until parent ends or Stop. The
// dispatcher subscribes here, before the Store's first read, so it misses no
// publication. Idempotent; a no-op after Stop.
func (r *clusterVisibilityRuntime) Start(parent context.Context) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.started || r.stopped {
		return
	}
	r.started = true
	ctx, cancel := context.WithCancel(parent)
	r.cancel = cancel
	signal, unsubscribe := r.store.Subscribe()
	var workers sync.WaitGroup
	workers.Add(2)
	go func() {
		defer workers.Done()
		r.store.Run(ctx)
	}()
	go func() {
		defer workers.Done()
		defer unsubscribe()
		r.dispatcher.run(ctx, signal)
	}()
	go func() {
		workers.Wait()
		close(r.done)
	}()
}

// firstRead is closed once the policy was read; nil — nothing to wait for —
// without a runtime.
func (r *clusterVisibilityRuntime) firstRead() <-chan struct{} {
	if r == nil {
		return nil
	}
	return r.store.FirstRead()
}

// WaitFirstRead waits for the first read of the policy, at most limit (not at
// all when that is used up): a process that serves before it does not know whom
// an administrator blocked.
func (r *clusterVisibilityRuntime) WaitFirstRead(ctx context.Context, limit time.Duration, log *logpkg.Logger) {
	if r == nil {
		return
	}
	select {
	case <-r.firstRead():
		return
	default:
	}
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-r.firstRead():
	case <-ctx.Done():
	case <-timer.C:
		if log != nil {
			log.TypedWarnf(logpkg.LogTypeAuth, "The policy is not read yet: requests are refused as not ready until it is")
		}
	}
}

// Stop ends both goroutines and waits for them; neither blocks on I/O
// without ctx (the Store's API calls and backoff sleeps are ctx-bound, every
// dispatch step is non-blocking). Idempotent.
func (r *clusterVisibilityRuntime) Stop() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.stopped = true
	started, cancel := r.started, r.cancel
	r.mu.Unlock()
	if !started {
		return
	}
	cancel()
	<-r.done
}
