// kubeaccess.go wires kubectl access on the hub: the token and grant cache, the writer,
// KubeAccessService, the observer of HubSessionService's GetSession, the
// leader's GC, its UserGroups applier and the seats and leases
// of kubectl under the hub's license. The
// kube-proxy process is built separately (kubeproxy_process.go, kubeproxy.go).
//
// Its settings (SCOUT_KUBE_ACCESS_*, kubeaccessconfig) are read from the
// process environment by Prepare (loadKubeAccessSettings), not by the core's
// config.Load, and validated where kubectl access can run.
//
// The service is registered on every main Scout of VorPilot Server, so a hub
// with the feature off answers FailedPrecondition; its backend is installed
// only where kubectl access runs: a standalone VorPilot Server with
// leader election, the visibility policy and the catalog, and
// SCOUT_KUBE_ACCESS_ENABLED=true.
package hub

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/impersonationconfig"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccess"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccessconfig"
	"vortilis.com/vorpilot/internal/enterprise/leadership"
	"vortilis.com/vorpilot/internal/enterprise/rpc"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/kubernetes"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// kubeAccessSettings are kubectl access's SCOUT_KUBE_ACCESS_*, loaded by
// Prepare before anything is allocated, with their Admins area rows.
type kubeAccessSettings struct {
	settings  kubeaccessconfig.Config
	adminVars []adminvars.Row
}

// loaded is the settings; nil without them (nil-safe).
func (s *kubeAccessSettings) loaded() *kubeaccessconfig.Config {
	if s == nil {
		return nil
	}
	return &s.settings
}

// loadKubeAccessSettings reads SCOUT_KUBE_ACCESS_* from env and validates them
// where kubectl access can run (kubeaccessconfig.Applies): malformed is refused
// everywhere, out of bounds only there.
func loadKubeAccessSettings(cfg *config.Config, env config.EnvSource) (*kubeAccessSettings, error) {
	settings, err := kubeaccessconfig.Load(env)
	if err != nil {
		return nil, fmt.Errorf("invalid kube access config: %w", err)
	}
	if kubeaccessconfig.Applies(cfg) {
		if err := settings.Validate(); err != nil {
			return nil, fmt.Errorf("invalid kube access config: %w", err)
		}
	}
	return &kubeAccessSettings{settings: *settings, adminVars: settings.AdminVariables(env)}, nil
}

// kubeAccessSource is the ClusterManager as kubectl access sees it: its
// neutral surface plus the impersonation the process's caller credential
// applies, which the proxy stamps on its own cached transport per request. A
// nil credential acts as nobody, so the proxy refuses.
type kubeAccessSource struct {
	*kubernetes.ClusterManager
	credential *impersonationconfig.CallerCredential
}

var _ kubeaccess.ClusterSource = kubeAccessSource{}

// AccessKey is the cluster's policy key (clusterKeys), the classifier the
// visibility gate uses.
func (s kubeAccessSource) AccessKey(clusterID string) (visibility.Key, bool) {
	return clusterKeys{s.ClusterManager}.AccessKey(clusterID)
}

// ImpersonationFor is the credential's decision for the caller in ctx, only
// where ClusterManager would act as the caller too (its guard: a standalone
// deployment, a user) — so kubectl access never impersonates where the rest of
// Scout would not.
func (s kubeAccessSource) ImpersonationFor(ctx context.Context) (rest.ImpersonationConfig, bool) {
	if s.ClusterManager.CallerKey(ctx) == "" {
		return rest.ImpersonationConfig{}, false
	}
	return s.credential.ImpersonationFor(ctx)
}

// kubeAccessHubApplies is the backend's enablement predicate.
func kubeAccessHubApplies(w wiring, policy *visibility.Store) bool {
	cfg := w.Config
	return cfg != nil && w.KubeAccess != nil && w.KubeAccess.Enabled && !cfg.Embedded && cfg.IsMainRole() &&
		w.OIDC != nil && w.InClusterConfig != nil && w.LeaseManager != nil && policy != nil && w.Catalog != nil
}

// wireKubeAccessHub registers the service and, where kubectl access runs,
// builds its backend. A nil runtime means the backend does not apply.
func wireKubeAccessHub(w wiring, policy *visibility.Store) (*kubeAccessHubRuntime, error) {
	if !w.Config.IsMainRole() {
		return nil, nil
	}
	if w.KubeAccess == nil {
		return nil, errors.New("kubectl access settings were not loaded")
	}
	settings := *w.KubeAccess
	if !kubeAccessHubApplies(w, policy) {
		svc := rpc.NewKubeAccessService(nil, w.OIDC, settings, w.Log)
		if err := w.Registrar.RegisterService(&sescoutv1.KubeAccessService_ServiceDesc, svc); err != nil {
			return nil, fmt.Errorf("register kube access service: %w", err)
		}
		return nil, nil
	}
	// The grants are renewed on the users' session polls: without the session
	// service they would expire under active users. Registered under the same
	// conditions kubeAccessHubApplies demands (the guard, the main role), so this
	// only catches a wiring change, before anything is built.
	if w.HubSession == nil {
		return nil, errors.New("kubectl access needs the hub's session service (the guard's GetSession)")
	}
	client, err := dynamic.NewForConfig(w.InClusterConfig)
	if err != nil {
		return nil, fmt.Errorf("kube access dynamic client: %w", err)
	}
	store, err := kubeaccess.NewStore(client, kubeaccess.StoreOptions{
		Namespace: w.PodNamespace, MissLookupQPS: settings.MissLookupQPS, Logger: w.Log,
	})
	if err != nil {
		return nil, err
	}
	// kubectl holds a seat like the UI, for the same time after its last use; the
	// use is written once per interval, so it is counted for that much longer.
	useWindow := w.OIDC.SessionTTL + settings.LastUsedWriteInterval
	w.Seats.SetKubectlUse(store.SeatUse(policy, useWindow))
	rules := kubeaccess.LeaseRules{MayRenew: w.Seats.MayRenew, CapHours: w.License.kubectlLeaseCapHours}
	writer, err := kubeaccess.NewWriter(client, kubeaccess.WriterOptions{
		Namespace: w.PodNamespace, MaxTokensPerUser: settings.MaxTokensPerUser,
		EmptyGrantGrace: settings.EmptyGrantGrace, Rules: rules, Logger: w.Log,
	})
	if err != nil {
		return nil, err
	}
	if w.HubAdmin != nil {
		w.HubAdmin.SetKubectlLeases(writer)
	}
	// Built with the feature off too (no source): the leader then drops what
	// objects applied before (usergroups_apply.go).
	userGroups, err := kubeaccess.NewUserGroupsApplier(store, w.UserGroups, writer, policy, settings.GCInterval, w.UserGroupsWriteTimeout, w.Log)
	if err != nil {
		return nil, err
	}
	caBundle, err := readKubeAccessCA(settings.CAFile)
	if err != nil {
		return nil, err
	}
	backend := &rpc.KubeAccessBackend{
		Writer: writer, Reader: store, Policy: policy, Catalog: w.Catalog,
		Visibility:  w.Catalog.PolicyVisibility(catalog.OIDCIdentity(w.OIDC)),
		Credentials: kubeaccess.Clusters{ClusterSource: kubeAccessSource{w.ClusterManager, w.CallerCredential}},
		CABundle:    caBundle,
		Rules:       rules,
		Seats:       w.Seats,
	}
	if w.UserGroups != nil {
		backend.UserGroups = w.UserGroups
	}
	svc := rpc.NewKubeAccessService(backend, w.OIDC, settings, w.Log)
	if err := w.Registrar.RegisterService(&sescoutv1.KubeAccessService_ServiceDesc, svc); err != nil {
		return nil, fmt.Errorf("register kube access service: %w", err)
	}
	w.HubSession.SetSessionObserver(svc.ObserveSession)
	w.Log.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
		"namespace":           w.PodNamespace,
		"max_tokens_per_user": settings.MaxTokensPerUser,
		"private_ca":          caBundle != "",
		"user_groups":         w.UserGroups != nil,
	}).Info("kubectl access enabled on the hub")
	return &kubeAccessHubRuntime{
		store: store, service: svc, userGroups: userGroups, leaseManager: w.LeaseManager, done: make(chan struct{}),
		leases: kubeaccess.NewLeaseKeeper(store, writer, policy, useWindow, w.Log),
	}, nil
}

// readKubeAccessCA reads the optional CA bundle handed out in kubeconfigs.
func readKubeAccessCA(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read SCOUT_KUBE_ACCESS_CA_FILE: %w", err)
	}
	return string(data), nil
}

// kubeAccessHubRuntime runs the cache and the session hook on every replica,
// GC, the UserGroups applier and the lease keeper on the leader. Nil-safe.
type kubeAccessHubRuntime struct {
	store        *kubeaccess.Store
	service      *rpc.KubeAccessService
	userGroups   *kubeaccess.UserGroupsApplier
	leases       *kubeaccess.LeaseKeeper
	leaseManager *leadership.LeaseManager

	mu      sync.Mutex
	started bool
	stopped bool
	cancel  context.CancelFunc
	done    chan struct{}
}

// Start runs the runtime until parent ends or Stop. Idempotent.
func (r *kubeAccessHubRuntime) Start(parent context.Context) {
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
	var workers sync.WaitGroup
	workers.Add(2)
	go func() { defer workers.Done(); r.store.Run(ctx) }()
	go func() { defer workers.Done(); r.service.RunSessionHook(ctx) }()
	r.leaseManager.RunWhenLeader("kube-access-gc", r.service.RunGC)
	r.leaseManager.RunWhenLeader("kube-access-user-groups", r.userGroups.Run)
	r.leaseManager.RunWhenLeader("kube-access-leases", r.leases.Run)
	go func() { workers.Wait(); close(r.done) }()
}

// Stop ends the runtime and waits for it. Idempotent.
func (r *kubeAccessHubRuntime) Stop() {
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
