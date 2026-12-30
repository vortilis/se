// kubeproxy_process.go runs the kube-proxy process: kubectl access
// through the hub. It is not an App: it builds only what proxying needs and
// never starts the gRPC server, the informer pools, the PF runtime, the
// catalog, leader election or the license validators. The open
// core knows nothing of this process: scoutmain hands the role to RunRole (roles.go).
//
// The process owns:
//   - its settings: the core's config.Load (logging, ClusterManager), the OIDC
//     guard's (oidcconfig), impersonation's (impersonationconfig), the
//     license's (licensingconfig), kubectl access's SCOUT_KUBE_ACCESS_*
//     (kubeaccessconfig), refused unless the process would impersonate, the
//     agents' (agentconfig:
//     the registry client of the kubectl half, agent discovery) and the hub's
//     (hub_settings.go: the registry client's limits, the visibility store);
//   - ClusterManager for the hub's kubeconfig — without Start: no health
//     validation (the hub leader does it), no file watcher (the kubeconfig is
//     written once at pod start; a change restarts the process with Scout);
//   - the local license (the Secret watchers of a dedicated process, no
//     validators, the read-only observer and the expiry tick). Every request
//     goes to a cluster as its caller (impersonationconfig.CallerCredential),
//     with a license and without; a process built without licensing serves none;
//   - the plain HTTP listener with /healthz and /readyz.
//
// The kubectl half — the policy, the tokens, the proxy, /kube/-/ and the agent
// registry consumer — is kubeproxy.go. Readiness is that half's (policy
// loaded, caches synced) and the CRD gate's (the CRDs of tokens and grants fit
// this version, crd_gate.go) — not the license.
package hub

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/hubcrds"
	"vortilis.com/vorpilot/internal/enterprise/impersonationconfig"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccess"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccessconfig"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/kubernetes"
	"vortilis.com/vorpilot/internal/observability/metrics"
	"vortilis.com/vorpilot/internal/observability/metricsserver"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

const kubeProxyShutdownTimeout = 10 * time.Second

// runKubeProxy loads the configuration and runs the kube-proxy process until
// SIGINT or SIGTERM; the exit code is 1 on failure.
func runKubeProxy() int {
	cfg, err := config.Load()
	if err == nil {
		var settings *kubeProxySettings
		if settings, err = loadKubeProxySettings(cfg, config.ProcessEnv()); err == nil {
			if err := runKubeProxyProcess(cfg, settings); err != nil {
				log.Printf("Kube-proxy failed: %v", err)
				return 1
			}
			return 0
		}
	}
	log.Printf("Failed to load kube-proxy configuration: %v", err)
	return 1
}

// runKubeProxyProcess runs the process for cfg with its validated settings.
func runKubeProxyProcess(cfg *config.Config, settings *kubeProxySettings) error {
	logger, err := logpkg.New(&logpkg.Config{
		Level: logpkg.LogLevel(cfg.Logger.Level), Format: cfg.Logger.Format, Output: cfg.Logger.Output,
		Component: cfg.Logger.Component, UseColoredOutput: cfg.Logger.UseColoredOutput, ForceLogTypes: cfg.Logger.ForceLogTypes,
	})
	if err != nil {
		return fmt.Errorf("create logger: %w", err)
	}
	defer func() { _ = logger.Close() }()
	logpkg.InitKlogBridge(logger)

	proxy, err := buildKubeProxy(cfg, settings, logger)
	if err != nil {
		return err
	}
	defer proxy.close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return proxy.run(ctx)
}

// kubeProxySettings are the process's own settings: kubectl access, the agent
// registry client and agent discovery the kubectl half consumes, and the hub
// settings of its registry client and visibility store.
type kubeProxySettings struct {
	kubeAccess *kubeaccessconfig.Config
	enrollment agentconfig.AgentEnrollmentConfig
	discovery  agentconfig.DiscoveryConfig
	hub        *hubSettings
}

// loadKubeProxySettings reads SCOUT_KUBE_ACCESS_* and refuses the process
// where it would not impersonate (kubeaccessconfig.ValidateProxy), then the
// agents' settings, validated for the role, and the hub's.
func loadKubeProxySettings(cfg *config.Config, env config.EnvSource) (*kubeProxySettings, error) {
	if !kubeaccessconfig.IsRole(cfg) {
		return nil, fmt.Errorf("the kube-proxy process needs SCOUT_PROCESS_ROLE=%s", kubeaccessconfig.Role)
	}
	kubeAccess, err := kubeaccessconfig.Load(env)
	if err != nil {
		return nil, fmt.Errorf("invalid kube access config: %w", err)
	}
	if err := kubeAccess.ValidateProxy(cfg); err != nil {
		return nil, err
	}
	agents, err := agentconfig.LoadSettings(cfg, env)
	if err != nil {
		return nil, err
	}
	hub, err := loadHubSettings(cfg, env)
	if err != nil {
		return nil, err
	}
	return &kubeProxySettings{kubeAccess: kubeAccess, enrollment: agents.Enrollment, discovery: agents.Discovery, hub: hub}, nil
}

// kubeProxyRuntime is everything the process built.
type kubeProxyRuntime struct {
	cfg            *config.Config
	settings       *kubeProxySettings
	log            *logpkg.Logger
	clusterManager *kubernetes.ClusterManager
	license        app.License
	role           kubeProxyHalf
	server         *http.Server
	names          *hubMetrics // the cluster names of its metrics; nil without them
	// crds holds readiness until the CRDs of tokens and grants fit this
	// version (crd_gate.go); nil passes.
	crds *crdGate
}

// kubeProxyHalf is the kubectl half the process runs (*kubeProxyRole; a fake
// in tests).
type kubeProxyHalf interface {
	// Handler serves every path except the probes, which the process answers.
	Handler() http.Handler
	// Ready reports whether the half may receive traffic — the license is
	// deliberately not part of it.
	Ready() bool
	// Run starts the half's caches and blocks until ctx ends.
	Run(ctx context.Context)
	// PolicyChanged re-evaluates open requests after a license change.
	PolicyChanged()
	// Close releases what the half built; idempotent. The process calls it only
	// after Run returned (run waits for it), or without Run on a failed build.
	Close()
}

func buildKubeProxy(cfg *config.Config, settings *kubeProxySettings, logger *logpkg.Logger) (*kubeProxyRuntime, error) {
	clusterManager, err := kubernetes.NewClusterManager(&cfg.Lifecycle.ClusterManager, logger)
	if err != nil {
		return nil, fmt.Errorf("create cluster manager: %w", err)
	}
	r := &kubeProxyRuntime{cfg: cfg, settings: settings, log: logger, clusterManager: clusterManager}
	if err := r.build(); err != nil {
		r.close()
		return nil, err
	}
	return r, nil
}

func (r *kubeProxyRuntime) build() error {
	ic, err := inClusterOnce(r.log)
	if err != nil {
		return err
	}
	if ic.InClusterConfig == nil {
		return errors.New("the kube-proxy process runs only inside a cluster")
	}
	// No lease manager: a dedicated process runs no validators. The license
	// reads the same in-cluster environment (inClusterOnce).
	license, err := (Extension{}).License(app.LicenseDeps{Config: r.cfg, Log: r.log})
	if err != nil {
		return err
	}
	r.license = license
	app.WireClusterManager(r.cfg, r.clusterManager)
	// The caller credential as the App does it: the verified caller, licensed or
	// not (licenseActive), under the configured group prefix — on
	// ClusterManager, whose informers of the catalog and agents read as the
	// caller like the hub's, and for the proxy, which stamps its own requests
	// with the same decision.
	impersonation := impersonationconfig.Load(config.ProcessEnv())
	credential := impersonationconfig.NewCallerCredential(func() bool { return licenseActive(license) }, impersonation, r.log)
	r.clusterManager.SetCallerCredential(credential)
	if err := configureAgentDiscovery(r.clusterManager, r.settings.discovery); err != nil {
		return err
	}
	// The guard's settings where the App would run one (its admin groups decide
	// who is an admin), without the verifier and session registry the process
	// does not use; who is blocked it reads from the policy (kubeaccess/proxy.go).
	if !app.AuthenticationRequired(r.cfg) {
		return errors.New("the kube-proxy process is a part of VorPilot Server: SCOUT_LICENSING_REQUIRED must be true")
	}
	oidcCfg := oidcconfig.Load(config.ProcessEnv())
	if err := oidcCfg.RequireAdminGroups(); err != nil {
		return err
	}

	role, err := newKubeProxyRole(kubeProxyDeps{
		Config: r.cfg, KubeAccess: r.settings.kubeAccess, Enrollment: r.settings.enrollment, Hub: r.settings.hub, OIDC: oidcCfg,
		ClusterManager: r.clusterManager, CallerCredential: credential, inClusterEnv: ic, Log: r.log,
	})
	if err != nil {
		return err
	}
	r.role = role
	if r.license != nil {
		r.license.OnChange(r.role.PolicyChanged)
	}
	// The proxy patches token status and deletes tokens; grants it only reads.
	if r.crds, err = newCRDGate(ic.InClusterConfig, []hubcrds.Schema{hubcrds.KubeAccessTokens, hubcrds.KubeAccessGrants}, r.log); err != nil {
		return fmt.Errorf("CRD check client: %w", err)
	}
	r.server = &http.Server{
		Addr:              r.settings.kubeAccess.ListenAddress,
		Handler:           kubeProxyHandler(r.role, r.crds),
		ReadHeaderTimeout: r.settings.kubeAccess.ReadHeaderTimeout,
	}
	return nil
}

// kubeProxyHandler answers the probes and hands every other path to the
// kubectl half untouched: it parses the raw path itself, and a ServeMux in
// front of it would clean or redirect it. Ready needs the half and the CRD
// gate (latched: once passed, never taken back).
func kubeProxyHandler(role kubeProxyHalf, crds *crdGate) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/healthz":
			w.WriteHeader(http.StatusOK)
		case "/readyz":
			if role.Ready() && crds.Passed() {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			role.Handler().ServeHTTP(w, req)
		}
	})
}

// run starts the license watchers, the kubectl half and the listener, and
// blocks until ctx ends or the listener fails.
func (r *kubeProxyRuntime) run(ctx context.Context) error {
	// The license's watchers, read-only observer and expiry tick keep the state
	// this process reports; no request depends on it, since a hub works without
	// a license, and the seats are the hub leader's.
	if r.license != nil {
		r.license.Start(ctx)
	}
	r.startMetricsServer(ctx)
	// run returns only after the kubectl half's Run did, whichever way it
	// ends (ctx, listener failure), so close never tears the half down under
	// a running Run.
	roleCtx, cancelRole := context.WithCancel(ctx)
	roleDone := make(chan struct{})
	go func() {
		defer close(roleDone)
		r.role.Run(roleCtx)
	}()
	crdsDone := make(chan struct{})
	go func() {
		defer close(crdsDone)
		r.crds.Run(roleCtx)
	}()
	defer func() {
		cancelRole()
		<-roleDone
		<-crdsDone
	}()

	serverErr := make(chan error, 1)
	go func() {
		r.log.TypedInfof(logpkg.LogTypeSystem, "kube-proxy listening on %s", r.server.Addr)
		if err := r.server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
		}
	}()
	select {
	case <-ctx.Done():
	case err := <-serverErr:
		return fmt.Errorf("kube-proxy listener: %w", err)
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), kubeProxyShutdownTimeout)
	defer cancel()
	_ = r.server.Shutdown(shutdownCtx)
	return nil
}

// kubeProxyRoleLabel is the role label of the kube-proxy's metrics.
const kubeProxyRoleLabel = "kube-proxy"

// startMetricsServer serves the process's metrics on SCOUT_METRICS_PORT:
// Go runtime and process, the proxy's own refusals by
// reason (scout_kubectl_refusals_total), and the Kubernetes
// API requests the proxy forwards to each cluster — scout_kube_api_* with role kube-proxy,
// counted by the transport of the clusters' own-credential configs, so a
// response writer is never wrapped (exec and port-forward hijack it). A
// failure is logged, never fatal.
func (r *kubeProxyRuntime) startMetricsServer(ctx context.Context) {
	if r.cfg.Metrics.Port == 0 {
		return
	}
	registry, err := metrics.NewRegistry(nil, nil, kubeaccess.Refusals)
	if err != nil {
		r.log.TypedWithFields(logpkg.LogTypeMetrics, map[string]any{"error": err.Error()}).Error("Metrics registry failed")
		return
	}
	// The agent clusters' names, as the hub labels them: the role holds the
	// registry client the hub's refresher reads.
	if role, ok := r.role.(*kubeProxyRole); ok && role.registry != nil {
		r.names = newNameRefresher(r.clusterManager, role.registry, r.log)
		r.names.Start(ctx)
	}
	server := metricsserver.New(r.cfg.Metrics.Port, metrics.WithRole(registry, kubeProxyRoleLabel), r.log)
	go func() {
		if err := server.Start(ctx); err != nil {
			r.log.TypedWithFields(logpkg.LogTypeMetrics, map[string]any{"error": err.Error()}).Error("Metrics server failed")
		}
	}()
}

// close releases what build opened: first the license's background work, so no
// state change reaches the half while it is torn down, then the half (its
// agent registry consumer), then ClusterManager. Safe on a partial build.
func (r *kubeProxyRuntime) close() {
	r.names.Stop() // nil-safe
	if r.license != nil {
		r.license.Stop()
	}
	if r.role != nil {
		r.role.Close()
	}
	if r.clusterManager != nil {
		_ = r.clusterManager.Stop()
	}
}
