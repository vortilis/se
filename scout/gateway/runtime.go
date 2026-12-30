// Package gateway runs the isolated tunnel-gateway registry process role from
// the shared Scout binary without constructing the public Scout application.
// Its settings are the core's (logging, metrics, licensing) and the agents'
// (agentconfig: SCOUT_GATEWAY_*, SCOUT_AGENT_*), which the caller loads and
// validates for the role (hub/roles.go).
package gateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/signal"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/agenttunnel"
	"vortilis.com/vorpilot/internal/enterprise/enrollment"
	"vortilis.com/vorpilot/internal/enterprise/gatewayserver"
	"vortilis.com/vorpilot/internal/enterprise/hubcrds"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/observability/metrics"
	"vortilis.com/vorpilot/internal/observability/metricsserver"
	"vortilis.com/vorpilot/internal/observability/ops"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// Run handles SIGINT/SIGTERM and blocks for the tunnel-gateway lifecycle.
func Run(cfg *config.Config, agents *agentconfig.Settings) error {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	return RunWithContext(ctx, cfg, agents)
}

// RunWithContext constructs the in-cluster registry runtime and serves until
// cancellation. It is exposed for focused lifecycle tests.
func RunWithContext(ctx context.Context, cfg *config.Config, agents *agentconfig.Settings) error {
	if err := validateRuntimeConfig(cfg, agents); err != nil {
		return err
	}
	logger, err := newGatewayLogger(cfg)
	if err != nil {
		return err
	}
	defer func() { _ = logger.Close() }()

	// The probes' port lives until the process exits, through the drain
	// window: liveness must hold while the replica drains or waits.
	state := newReadiness()
	healthCtx, stopHealth := context.WithCancel(context.WithoutCancel(ctx))
	healthDone, err := startHealthServer(healthCtx, agents.Gateway.HealthAddress, state, logger)
	if err != nil {
		stopHealth()
		return fmt.Errorf("listen for health probes: %w", err)
	}
	defer func() {
		stopHealth()
		<-healthDone
	}()
	clients, err := newKubeClients(agents.Gateway)
	if err != nil {
		return err
	}
	if err := waitForStartChecks(ctx, startChecks(agents.Gateway, clients, logger), state, startCheckRetry, logger); err != nil {
		return normalizeServerExit(err)
	}
	store, agentSessions, live, err := newRegistryState(ctx, agents, clients)
	if err != nil {
		return err
	}
	var tunnel *agenttunnel.Gateway
	var tunnelMetrics []prometheus.Collector
	if agents.Gateway.Tunnel.Enabled {
		if tunnel, err = agenttunnel.New(agents.Gateway, agents.Enrollment, store, agentSessions, live, logger); err != nil {
			return err
		}
		tunnelMetrics = tunnel.Collectors()
		// The gateway knows no kubeconfig clusters: an agent is labeled with
		// its registration's display name (no catalog suffix rule).
		ops.SetClusterNamer(tunnel.ClusterName)
	}
	startMetricsServer(ctx, cfg, logger, tunnelMetrics...)
	registryServer, err := newRegistryServer(agents, store, agentSessions, live, tunnel, logger)
	if err != nil {
		return err
	}
	logger.TypedInfo(logpkg.LogTypeSystem, "Tunnel-gateway registry runtime initialized")
	if !agents.Enrollment.Enabled {
		state.setReady()
		return normalizeServerExit(registryServer.Start(ctx))
	}
	enrollmentService, err := enrollment.NewService(store, agentSessions, agents.Enrollment, logger)
	if err != nil {
		return err
	}
	if tunnel != nil {
		enrollmentService.EnableAgentUpgradeMarks(store, live)
	}
	enrollmentServer, err := gatewayserver.NewAgentEnrollmentServer(agents.Enrollment, enrollmentService, logger)
	if err != nil {
		return err
	}
	parts := gatewayParts{
		registryShutdown:   agents.Gateway.ShutdownTimeout,
		enrollmentShutdown: agents.Enrollment.BootstrapShutdownTimeout,
		coordinator:        agentSessions.Run,
		background: []func(context.Context) error{func(runCtx context.Context) error {
			return enrollmentService.RunAgentCAKeyFence(runCtx, agents.Gateway.WatchRetryDelay, int64(agents.Gateway.SnapshotPageSize))
		}, func(runCtx context.Context) error {
			return runEnrollmentTokenCleanup(runCtx, store, agents.Enrollment, logger)
		}, func(runCtx context.Context) error {
			// Logs only: a serving replica keeps serving (hubcrds.Monitor).
			hubcrds.Monitor(runCtx, clients.dynamic, registrationSchemas, hubcrds.MonitorInterval, logger)
			return runCtx.Err()
		}},
	}
	if agents.Enrollment.EnrollmentRequestsEnabled {
		requests, err := registry.NewEnrollmentRequestReceiver(store, registry.EnrollmentRequestLimits{
			MaxTTL: agents.Enrollment.TokenMaxTTL, MaxInstallations: agents.Enrollment.TokenMaxInstallations,
		}, agents.Gateway.WatchRetryDelay, logger)
		if err != nil {
			return err
		}
		parts.background = append(parts.background, requests.Run)
	}
	if parts.registry, err = serveGRPC("registry", registryServer.GRPC(), registryServer.Listen); err != nil {
		return err
	}
	if parts.enrollment, err = serveGRPC("agent identity", enrollmentServer.GRPC(), enrollmentServer.Listen); err != nil {
		return err
	}
	if tunnel != nil {
		if err := addTunnel(&parts, tunnel); err != nil {
			return err
		}
	}
	// Every listener is open: the replica may be counted and announced.
	state.setReady()
	parts.beforeStop = func() { state.setNotReady("stopping") }
	return runGateway(ctx, parts)
}

// kubeClients are the gateway's Kubernetes API clients, built once for the
// start checks and the registry.
type kubeClients struct {
	dynamic dynamic.Interface
	kube    kubernetes.Interface
}

func newKubeClients(gateway agentconfig.GatewayConfig) (kubeClients, error) {
	restConfig, err := rest.InClusterConfig()
	if err != nil {
		return kubeClients{}, fmt.Errorf("load in-cluster Kubernetes config: %w", err)
	}
	restConfig.QPS = gateway.KubeAPIQPS
	restConfig.Burst = gateway.KubeAPIBurst
	dynamicClient, err := dynamic.NewForConfig(restConfig)
	if err != nil {
		return kubeClients{}, fmt.Errorf("create dynamic Kubernetes client: %w", err)
	}
	kubeClient, err := kubernetes.NewForConfig(restConfig)
	if err != nil {
		return kubeClients{}, fmt.Errorf("create typed Kubernetes client: %w", err)
	}
	return kubeClients{dynamic: dynamicClient, kube: kubeClient}, nil
}

// registrationSchemas are the CRDs the gateway writes.
var registrationSchemas = []hubcrds.Schema{hubcrds.RemoteClusterRegistrations}

// startChecks are what the gateway needs before it touches the registry: the
// registry namespace must be this hub's (registry_owner.go), and the
// registrations' CRD must fit this version (hubcrds), or the API server would
// drop what the gateway writes.
func startChecks(gateway agentconfig.GatewayConfig, clients kubeClients, logger *logpkg.Logger) []startCheck {
	return []startCheck{{
		name: "CRDs",
		check: func(ctx context.Context) error {
			return hubcrds.CheckAll(ctx, clients.dynamic, registrationSchemas)
		},
	}, {
		name: "registry namespace",
		check: func(ctx context.Context) error {
			return registry.ClaimRegistryNamespace(ctx, clients.kube, gateway.RegistryNamespace, gateway.HubNamespace,
				func(stale registry.StaleBinding) {
					logger.TypedWithFields(logpkg.LogTypeSystem, map[string]any{
						"registry_namespace": gateway.RegistryNamespace,
						"role_binding":       stale.Name,
						"hub_namespace":      stale.ServiceNamespace,
					}).Warn("Registry RoleBinding of a removed hub ignored: its ServiceAccount is gone; delete the RoleBinding")
				})
		},
	}}
}

// gatewayRoleLabel is the role label of the tunnel gateway's metrics.
const gatewayRoleLabel = "gateway"

// startMetricsServer serves Go runtime and process metrics on SCOUT_METRICS_PORT
// until ctx ends: the gateway carries every agent tunnel, so its
// memory matters as much as the hub's. The gateway has no informers or app
// collector, hence a registry without them. Failures are logged, not fatal.
func startMetricsServer(ctx context.Context, cfg *config.Config, logger *logpkg.Logger, extra ...prometheus.Collector) {
	registry, err := metrics.NewRegistry(nil, nil, extra...)
	if err != nil {
		logger.TypedWithFields(logpkg.LogTypeMetrics, map[string]any{"error": err.Error()}).Error("Metrics registry failed")
		return
	}
	server := metricsserver.New(cfg.Metrics.Port, metrics.WithRole(registry, gatewayRoleLabel), logger)
	if server == nil {
		return
	}
	go func() {
		if err := server.Start(ctx); err != nil {
			logger.TypedWithFields(logpkg.LogTypeMetrics, map[string]any{"error": err.Error()}).Error("Metrics server failed")
		}
	}()
}

// addTunnel adds the two tunnel listeners and the tunnel's background work.
func addTunnel(parts *gatewayParts, tunnel *agenttunnel.Gateway) error {
	agentServer, err := tunnel.AgentServer()
	if err != nil {
		return err
	}
	scoutServer, err := tunnel.ScoutServer()
	if err != nil {
		return err
	}
	if parts.tunnelAgents, err = serveGRPC("agent tunnel", agentServer, tunnel.ListenAgents); err != nil {
		return err
	}
	if parts.tunnelScout, err = serveGRPC("Scout tunnel", scoutServer, tunnel.ListenScout); err != nil {
		return err
	}
	parts.tunnel = tunnel
	parts.background = append(parts.background, func(runCtx context.Context) error {
		tunnel.RunBackground(runCtx)
		return runCtx.Err()
	})
	return nil
}

// validateRuntimeConfig runs every pre-flight check RunWithContext needs before
// it creates the logger or touches the cluster, so a misconfigured role fails
// without side effects. Check order is part of the contract: the first failing
// check decides which error the operator sees.
func validateRuntimeConfig(cfg *config.Config, agents *agentconfig.Settings) error {
	if cfg == nil || !agentconfig.IsTunnelGatewayRole(cfg) || agents == nil {
		return fmt.Errorf("tunnel-gateway process role configuration is required")
	}
	if err := agents.Gateway.Validate(cfg.ProcessRole); err != nil {
		return err
	}
	if err := agents.Enrollment.Validate(cfg.ProcessRole, cfg.LicensingRequired, cfg.Embedded); err != nil {
		return err
	}
	if agents.Enrollment.Enabled {
		if err := agents.Enrollment.ValidateCertificateOverlap(agents.Gateway.MaxInstancesPerCluster); err != nil {
			return err
		}
	}
	if agents.Gateway.Tunnel.Enabled {
		if !agents.Enrollment.Enabled {
			return fmt.Errorf("the agent tunnel requires agent enrollment")
		}
		if err := validateGatewayPorts(agents); err != nil {
			return err
		}
	}
	return validateHealthPort(cfg, agents)
}

// validateHealthPort keeps the probes' port off every other port of the
// process: a clash would fail the start after the checks, or answer a probe
// with a listener that is not the health server.
func validateHealthPort(cfg *config.Config, agents *agentconfig.Settings) error {
	_, health, err := net.SplitHostPort(agents.Gateway.HealthAddress)
	if err != nil {
		return fmt.Errorf("SCOUT_GATEWAY_HEALTH_ADDRESS must be a valid host:port")
	}
	others := []struct{ name, address string }{
		{"SCOUT_GATEWAY_LISTEN_ADDRESS", agents.Gateway.ListenAddress},
		{"SCOUT_AGENT_BOOTSTRAP_LISTEN_ADDRESS", agents.Enrollment.BootstrapListenAddress},
		{"SCOUT_GATEWAY_TUNNEL_AGENT_ADDRESS", agents.Gateway.Tunnel.AgentAddress},
		{"SCOUT_GATEWAY_TUNNEL_SCOUT_ADDRESS", agents.Gateway.Tunnel.ScoutAddress},
	}
	if cfg.Metrics.Port > 0 {
		others = append(others, struct{ name, address string }{"SCOUT_METRICS_PORT", fmt.Sprintf(":%d", cfg.Metrics.Port)})
	}
	for _, other := range others {
		if _, port, err := net.SplitHostPort(other.address); err == nil && port == health {
			return fmt.Errorf("SCOUT_GATEWAY_HEALTH_ADDRESS and %s must use distinct ports", other.name)
		}
	}
	return nil
}

func newGatewayLogger(cfg *config.Config) (*logpkg.Logger, error) {
	logger, err := logpkg.New(&logpkg.Config{
		Level:            logpkg.LogLevel(cfg.Logger.Level),
		Format:           cfg.Logger.Format,
		Output:           cfg.Logger.Output,
		Component:        "tunnel-gateway",
		UseColoredOutput: cfg.Logger.UseColoredOutput,
		ForceLogTypes:    cfg.Logger.ForceLogTypes,
	})
	if err != nil {
		return nil, fmt.Errorf("create tunnel-gateway logger: %w", err)
	}
	return logger, nil
}

// newRegistryState builds the durable store, the agent session coordinator
// (initialized from a full snapshot) and the replica-local live registry.
func newRegistryState(ctx context.Context, agents *agentconfig.Settings, clients kubeClients) (*registry.KubernetesStore, *registry.AgentSessionCoordinator, *registry.LiveRegistry, error) {
	gateway, enrollmentCfg := agents.Gateway, agents.Enrollment
	store, err := registry.NewKubernetesStore(
		clients.dynamic,
		clients.kube,
		gateway.RegistryNamespace,
		gateway.RouteDomain,
		registry.WithRecoveryReconcileTimeout(enrollmentCfg.RecoveryReconcileTimeout),
		registry.WithAccessCredentialLimits(enrollmentCfg.AccessCredentialMaxTTL, enrollmentCfg.BootstrapMaxMessageBytes),
	)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := store.Check(ctx); err != nil {
		return nil, nil, nil, fmt.Errorf("registry store is not ready: %w", err)
	}
	agentSessions, err := registry.NewAgentSessionCoordinator(
		store,
		gateway.WatchRetryDelay,
		int64(gateway.SnapshotPageSize),
		gateway.MaxLiveClusters,
		gateway.MaxInstancesPerCluster,
	)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := agentSessions.Initialize(ctx); err != nil {
		return nil, nil, nil, fmt.Errorf("agent lifecycle snapshot is not ready: %w", err)
	}
	live, err := registry.NewLiveRegistry(gateway.MaxLiveClusters, gateway.MaxInstancesPerCluster)
	if err != nil {
		return nil, nil, nil, err
	}
	return store, agentSessions, live, nil
}

// newRegistryServer builds the registry service and its listener; tunnel is
// nil while the agent tunnel is off.
func newRegistryServer(
	agents *agentconfig.Settings,
	store *registry.KubernetesStore,
	agentSessions *registry.AgentSessionCoordinator,
	live *registry.LiveRegistry,
	tunnel *agenttunnel.Gateway,
	logger *logpkg.Logger,
) (*gatewayserver.RegistryServer, error) {
	var reporter registry.TunnelReplicaReporter
	if tunnel != nil {
		reporter = tunnel
	}
	service, err := registry.NewService(
		store,
		live,
		agents.Gateway.WatchRetryDelay,
		agents.Gateway.SnapshotPageSize,
		agents.Gateway.MaxMessageBytes,
		logger,
		append(enrollmentServiceOptions(agents, store, agentSessions), registry.WithReplicaIdentity(agenttunnel.ReplicaID(), reporter))...,
	)
	if err != nil {
		return nil, err
	}
	return gatewayserver.NewRegistryServer(agents.Gateway, service, logger)
}

// enrollmentServiceOptions turns on the agent admin and enrollment surface of
// the registry service; none of it exists while agent enrollment is off.
func enrollmentServiceOptions(agents *agentconfig.Settings, store *registry.KubernetesStore, agentSessions *registry.AgentSessionCoordinator) []registry.ServiceOption {
	if !agents.Enrollment.Enabled {
		return nil
	}
	return []registry.ServiceOption{
		registry.WithEnrollmentStore(store, agents.Enrollment),
		registry.WithAgentLifecycleStore(store),
		registry.WithAgentSessions(agentSessions),
		registry.WithAccessCredentialStore(store),
		registry.WithEnrollmentTokenInventory(store),
		registry.WithRegistrationRemover(store),
		registry.WithAgentCertificateReader(store, agents.Enrollment.AgentExpiredRenewalGrace),
		registry.WithAgentUpgradeMarks(store),
		registry.WithDisplayNames(store),
		registry.WithAgentInstallSettings(registry.AgentInstallSettings{
			InstallFile: agents.Gateway.AgentInstallFile,
			RouteDomain: agents.Gateway.RouteDomain,
			CACertFile:  agents.Enrollment.AgentCACertFile,

			EnrollmentRequests: agents.Enrollment.EnrollmentRequestsEnabled,
			RegistryNamespace:  agents.Gateway.RegistryNamespace,
		}),
	}
}

func validateGatewayPorts(agents *agentconfig.Settings) error {
	addresses := []struct {
		name  string
		value string
	}{
		{"SCOUT_GATEWAY_LISTEN_ADDRESS", agents.Gateway.ListenAddress},
		{"SCOUT_AGENT_BOOTSTRAP_LISTEN_ADDRESS", agents.Enrollment.BootstrapListenAddress},
		{"SCOUT_GATEWAY_TUNNEL_AGENT_ADDRESS", agents.Gateway.Tunnel.AgentAddress},
		{"SCOUT_GATEWAY_TUNNEL_SCOUT_ADDRESS", agents.Gateway.Tunnel.ScoutAddress},
	}
	seen := make(map[string]string, len(addresses))
	for _, address := range addresses {
		_, port, err := net.SplitHostPort(address.value)
		if err != nil {
			return fmt.Errorf("%s must be a valid host:port", address.name)
		}
		if previous, ok := seen[port]; ok {
			return fmt.Errorf("%s and %s must use distinct ports", previous, address.name)
		}
		seen[port] = address.name
	}
	return nil
}

func normalizeServerExit(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return nil
	}
	return err
}

type enrollmentTokenCleaner interface {
	CleanupExpiredEnrollmentTokens(context.Context, int64) (int, error)
}

func runEnrollmentTokenCleanup(ctx context.Context, cleaner enrollmentTokenCleaner, cfg agentconfig.AgentEnrollmentConfig, logger *logpkg.Logger) error {
	cleanup := func() {
		removed, err := cleaner.CleanupExpiredEnrollmentTokens(ctx, cfg.TokenCleanupPageSize)
		if err != nil && !errors.Is(err, context.Canceled) {
			logger.TypedWithFields(logpkg.LogTypeSystem, map[string]any{"error": err.Error()}).Warn("Enrollment token cleanup failed")
		} else if removed > 0 {
			logger.TypedWithFields(logpkg.LogTypeSystem, map[string]any{"removed": removed}).Info("Stale enrollment state removed")
		}
	}
	cleanup()
	ticker := time.NewTicker(cfg.TokenCleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			cleanup()
		}
	}
}

// servedListener is one listener the gateway serves and stops in stages.
type servedListener struct {
	name     string
	serve    func() error // returns once stopped
	graceful func()       // stop taking connections and calls; returns when they ended
	stop     func()       // end everything now
}

// serveGRPC opens a listener for server; the server starts serving in
// runGateway.
func serveGRPC(name string, server *grpc.Server, listen func() (net.Listener, error)) (*servedListener, error) {
	listener, err := listen()
	if err != nil {
		return nil, err
	}
	return &servedListener{
		name:     name,
		serve:    func() error { return server.Serve(listener) },
		graceful: server.GracefulStop,
		stop:     server.Stop,
	}, nil
}

// tunnelDrainer is the agent tunnel's part of the stop (agenttunnel.Gateway).
type tunnelDrainer interface {
	BeginDrain()
	WaitDrained(context.Context)
	CloseConnections()
}

// gatewayParts are what runGateway serves and stops.
type gatewayParts struct {
	registry, enrollment      *servedListener
	tunnelAgents, tunnelScout *servedListener // nil while the tunnel is off
	tunnel                    tunnelDrainer   // nil while the tunnel is off
	registryShutdown          time.Duration
	enrollmentShutdown        time.Duration
	background                []func(context.Context) error
	coordinator               func(context.Context) error
	// beforeStop runs once serving ends, before the listeners stop: the
	// replica leaves readiness first. Nil runs nothing.
	beforeStop func()
}

// runGateway serves until ctx ends or anything fails, then stops in stages.
// On SIGTERM:
//  1. the tunnel stops admitting agent connections (Unavailable: agents use
//     the other replicas) and dials (GATEWAY_DRAINING);
//  2. the Scout listener stops gracefully in the background — GOAWAY, no new
//     Dial streams, the joined ones go on;
//  3. the agent identity listener stops gracefully in the background — no new
//     connections; the established lifecycle streams stay until step 6;
//  4. every agent is told the replica is draining;
//  5. the drain window, ended early when no stream is left. All the while the
//     session coordinator, its watch and the CA key fence keep running — a
//     revoke during the window still cuts at once — and the registry listener
//     serves fully (access watches, Scout's census);
//  6. every listener stops — the tunnel listeners gracefully, so the status of
//     each stream the window ended reaches its peer, alongside the registry
//     listener and within its shutdown bound;
//  7. the background work, then the coordinator.
//
// A failure skips the window: what failed cannot serve it anyway.
func runGateway(ctx context.Context, parts gatewayParts) error {
	coordinatorCtx, cancelCoordinator := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelCoordinator()
	backgroundCtx, cancelBackground := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelBackground()
	coordinatorDone := make(chan error, 1)
	go func() { coordinatorDone <- parts.coordinator(coordinatorCtx) }()
	failures := make(chan error, len(parts.background)+4)
	backgroundDone := make(chan struct{}, len(parts.background))
	for _, task := range parts.background {
		go func() {
			if err := task(backgroundCtx); err != nil && backgroundCtx.Err() == nil {
				failures <- err
			}
			backgroundDone <- struct{}{}
		}()
	}
	listeners := parts.listeners()
	served := make(chan struct{}, len(listeners))
	for _, listener := range listeners {
		go func() {
			if err := listener.serve(); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
				failures <- fmt.Errorf("serve the %s listener: %w", listener.name, err)
			}
			served <- struct{}{}
		}()
	}

	var first error
	select {
	case <-ctx.Done():
	case first = <-failures:
	case first = <-coordinatorDone:
		if first == nil {
			first = errors.New("agent session coordinator stopped")
		}
		coordinatorDone <- first
	}
	if parts.beforeStop != nil {
		parts.beforeStop()
	}
	parts.stopListeners(first == nil)
	for range listeners {
		<-served
	}
	cancelBackground()
	for range parts.background {
		<-backgroundDone
	}
	cancelCoordinator()
	<-coordinatorDone
	return normalizeServerExit(first)
}

func (p gatewayParts) listeners() []*servedListener {
	listeners := []*servedListener{p.registry, p.enrollment}
	if p.tunnelAgents != nil {
		listeners = append(listeners, p.tunnelAgents, p.tunnelScout)
	}
	return listeners
}

// stopListeners runs steps 1–6 of runGateway; drain gives the tunnel its
// window.
func (p gatewayParts) stopListeners(drain bool) {
	if p.tunnel == nil {
		stopWithin(p.enrollment, p.enrollmentShutdown)
		stopWithin(p.registry, p.registryShutdown)
		return
	}
	p.tunnel.BeginDrain()
	scoutStopped := background(p.tunnelScout.graceful)
	enrollmentStopped := background(p.enrollment.graceful)
	if drain {
		p.tunnel.WaitDrained(context.Background())
	}
	p.tunnel.CloseConnections()
	// The streams just ended with a status. The tunnel listeners stop
	// gracefully so those trailers reach Scout and the agents; a hard stop
	// here cut the transports first, and the peers read EOF instead of "the
	// gateway replica stopped". The registry stops alongside under the same
	// bound, so the Pod's grace period (drain + shutdown timeout) still holds.
	agentsStopped := background(p.tunnelAgents.graceful)
	registryStopped := background(func() { stopWithin(p.registry, p.registryShutdown) })
	awaitWithin(p.registryShutdown, func() {
		p.tunnelAgents.stop()
		p.tunnelScout.stop()
	}, scoutStopped, agentsStopped)
	p.enrollment.stop()
	<-enrollmentStopped
	<-registryStopped
}

// awaitWithin waits for stops already under way; after bound, it calls
// stopNow and waits for them to finish.
func awaitWithin(bound time.Duration, stopNow func(), stopped ...<-chan struct{}) {
	timer := time.NewTimer(bound)
	defer timer.Stop()
	for _, done := range stopped {
		select {
		case <-done:
		case <-timer.C:
			stopNow()
			for _, rest := range stopped {
				<-rest
			}
			return
		}
	}
}

// stopWithin stops listener gracefully, and at once after bound.
func stopWithin(listener *servedListener, bound time.Duration) {
	stopped := background(listener.graceful)
	timer := time.NewTimer(bound)
	defer timer.Stop()
	select {
	case <-stopped:
	case <-timer.C:
		listener.stop()
		<-stopped
	}
}

func background(run func()) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		run()
	}()
	return done
}
