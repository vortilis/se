// Package remoteagent runs the chart-installed spoke agent: credential
// publisher and tunnel. Its only listener is the health endpoint, and it never
// exposes Kubernetes credentials to the frontend. Every replica serves its own
// control stream and tunnel (tunnel_client.go); the replica that holds the
// writer Lease (election.go) also enrolls, renews, recovers, and publishes
// (writer.go).
package remoteagent

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/enrollment"
	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

var errIdentityRotated = errors.New("remote-agent identity rotated")

type runtime struct {
	cfg         agentconfig.AgentRuntimeConfig
	kube        kubernetes.Interface
	restConfig  *rest.Config
	identities  *identityStore
	namespace   string
	fingerprint string
	instanceID  string
	now         func() time.Time
	logger      *logpkg.Logger
	// identityWake: the local writer persisted a new identity.
	identityWake chan struct{}
	// recovery: local serve saw the gateway reject the identity.
	recovery chan struct{}
	// serve keeps one identity served; injectable so the loop in run is
	// testable without a gateway.
	serve func(context.Context, identity) (time.Duration, error)
	// switchJitter picks a delay in [0, window] for adopting a renewal.
	switchJitter func(time.Duration) time.Duration
	// writerFor builds the writer for one tenure; injectable so the election
	// loop is testable without a gateway.
	writerFor func(stepDown func()) *credentialWriter
	// events outlives the tenures so a Lease handover does not repeat what
	// was already reported (events.go).
	events *identityEvents
	// tunnels outlives the served identities: a renewal hands its
	// connections over instead of restarting them; nil without the tunnel.
	tunnels *tunnelManager
}

// Run uses in-cluster identity and handles SIGINT/SIGTERM.
func Run(cfg *agentconfig.AgentRuntimeConfig) error {
	if cfg == nil {
		return fmt.Errorf("remote-agent config is required")
	}
	logger, err := newRemoteAgentLogger(cfg.Logger)
	if err != nil {
		return err
	}
	defer func() { _ = logger.Close() }()
	return runWithSignals(cfg, logger)
}

// RunProcessFromEnv owns process-level configuration and typed startup errors.
func RunProcessFromEnv() int {
	logger, err := newRemoteAgentLogger(agentconfig.LoadAgentRuntimeLoggerConfigFromEnv())
	if err != nil {
		fallbackConfig := logpkg.DefaultConfig()
		fallbackConfig.Component = "remote-agent"
		fallbackConfig.ForceLogTypes = true
		fallback, fallbackErr := logpkg.New(fallbackConfig)
		if fallbackErr == nil {
			fallback.TypedWithFields(logpkg.LogTypeConfig, map[string]any{
				"error": err.Error(),
			}).Error("Failed to create remote-agent logger")
			_ = fallback.Close()
		}
		return 1
	}
	defer func() { _ = logger.Close() }()

	cfg, err := agentconfig.LoadAgentRuntimeConfigFromEnv()
	if err != nil {
		logger.TypedWithFields(logpkg.LogTypeConfig, map[string]any{
			"error": err.Error(),
		}).Error("Failed to load remote-agent configuration")
		return 1
	}
	if err := runWithSignals(cfg, logger); err != nil {
		logger.TypedWithFields(logpkg.LogTypeSystem, map[string]any{
			"error": err.Error(),
		}).Error("Remote-agent failed")
		return 1
	}
	return 0
}

func newRemoteAgentLogger(cfg config.LoggerConfig) (*logpkg.Logger, error) {
	logger, err := logpkg.New(&logpkg.Config{
		Level:            logpkg.LogLevel(cfg.Level),
		Format:           cfg.Format,
		Output:           cfg.Output,
		Component:        "remote-agent",
		UseColoredOutput: cfg.UseColoredOutput,
		ForceLogTypes:    true,
	})
	if err != nil {
		return nil, fmt.Errorf("create remote-agent logger: %w", err)
	}
	return logger, nil
}

func runWithSignals(cfg *agentconfig.AgentRuntimeConfig, logger *logpkg.Logger) error {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	restConfig, err := rest.InClusterConfig()
	if err != nil {
		return fmt.Errorf("load in-cluster Kubernetes config: %w", err)
	}
	if cfg.MetricsPort > 0 {
		observeKubeAPI(restConfig)
		startMetricsServer(ctx, cfg.MetricsPort, logger)
	}
	kube, err := kubernetes.NewForConfig(restConfig)
	if err != nil {
		return fmt.Errorf("create in-cluster Kubernetes client: %w", err)
	}
	return RunWithContext(ctx, cfg, restConfig, kube, logger)
}

// RunWithContext is exposed for focused runtime tests.
func RunWithContext(ctx context.Context, cfg *agentconfig.AgentRuntimeConfig, restConfig *rest.Config, kube kubernetes.Interface, logger *logpkg.Logger) error {
	if cfg == nil || restConfig == nil || kube == nil || logger == nil {
		return fmt.Errorf("remote-agent config, REST config, Kubernetes client, and logger are required")
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	namespace, err := readNamespace(cfg.NamespaceFile)
	if err != nil {
		return err
	}
	kubeSystem, err := kube.CoreV1().Namespaces().Get(ctx, "kube-system", metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("read kube-system namespace identity: %w", err)
	}
	if kubeSystem.UID == "" {
		return fmt.Errorf("kube-system namespace UID is empty")
	}
	// client-go leader election reports through klog; route it into the
	// typed log instead of raw stderr lines.
	logpkg.InitKlogBridge(logger)
	runtime := &runtime{
		cfg: *cfg, kube: kube, restConfig: rest.CopyConfig(restConfig), namespace: namespace,
		identities:  newIdentityStore(kube, namespace, cfg.IdentitySecretName),
		fingerprint: enrollment.ClusterFingerprint(string(kubeSystem.UID)), instanceID: uuid.NewString(),
		now: time.Now, logger: logger,
		identityWake: make(chan struct{}, 1), recovery: make(chan struct{}, 1),
		switchJitter: func(window time.Duration) time.Duration { return time.Duration(rand.Int64N(int64(window) + 1)) },
	}
	runtime.serve = runtime.serveIdentity
	runtime.writerFor = runtime.newCredentialWriter
	runtime.events = newIdentityEvents(kube, namespace, cfg.PodName, runtime.now, cfg.RPCTimeout, logger)
	if cfg.TunnelEnabled {
		apiHost, apiPort, err := kubernetesAPIAddress(restConfig.Host)
		if err != nil {
			return err
		}
		apiAddress := net.JoinHostPort(apiHost, strconv.FormatUint(uint64(apiPort), 10))
		runtime.tunnels = newTunnelManager(*cfg, runtime.instanceID, apiAddress, runtime.events, logger)
		stopTunnel := runtime.startTunnel(ctx)
		defer stopTunnel()
	}
	electionCtx, cancelElection := context.WithCancel(ctx)
	electionDone := make(chan struct{})
	go func() {
		defer close(electionDone)
		runtime.runWriterElection(electionCtx)
	}()
	defer func() {
		cancelElection()
		<-electionDone
	}()
	return runtime.run(ctx)
}

// startTunnel runs the tunnel and its health endpoint until ctx ends (SIGTERM);
// the returned stop drains the tunnel within the shutdown window and waits.
func (r *runtime) startTunnel(ctx context.Context) func() {
	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		r.tunnels.run(ctx)
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		if err := runHealthServer(ctx, r.cfg.TunnelHealthAddress, r.tunnels.ready, r.logger); err != nil {
			r.logger.TypedWithFields(logpkg.LogTypeSystem, map[string]any{"error": err.Error()}).Error("Remote-agent health endpoint failed")
		}
	}()
	return func() {
		<-done
		<-done
		r.tunnels.drain(r.cfg.TunnelShutdownTimeout)
	}
}

// newCredentialWriter wires the writer duties to this runtime. stepDown is nil
// when the process is the only possible writer.
func (r *runtime) newCredentialWriter(stepDown func()) *credentialWriter {
	return &credentialWriter{
		loadOrCreate: r.identities.loadOrCreate, load: r.identities.load,
		bootstrap: r.bootstrap, renewExpired: r.renewExpiredAndSave, events: r.events,
		renew: r.renewAndSave, publish: r.publishWithIdentity,
		renewalDeadline:    r.certificateRenewalDeadline,
		identityWritten:    func() { wake(r.identityWake) },
		recovery:           r.recovery,
		stepDown:           stepDown,
		stepDownAfter:      r.cfg.EffectiveWriterStepDownAfter(),
		tokenRefreshBefore: r.cfg.TokenRefreshBefore,
		retryInitialDelay:  r.cfg.RetryInitialDelay, retryMaxDelay: r.cfg.RetryMaxDelay,
		now: r.now, logger: r.logger,
	}
}

// run is the serve loop every replica runs. It only reads the identity; when
// the gateway rejects it, the local writer (if this replica holds the Lease)
// is asked to recover, and every replica waits for the persisted result.
func (r *runtime) run(ctx context.Context) error {
	delay := r.cfg.RetryInitialDelay
	// reportedExpiry: the expired certificate already reported at warning
	// level; the loop retries every few seconds for as long as an outage of
	// the hub lasts, so later lines are informational.
	var reportedExpiry time.Time
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		current, err := r.identities.load(ctx)
		if err == nil && !current.hasCertificate(r.now()) {
			err = errIdentityPending
		}
		var servedFor time.Duration
		if err == nil {
			servedFor, err = r.serve(ctx, current)
		}
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, errIdentityRotated) {
			delay = r.cfg.RetryInitialDelay
			continue
		}
		if identityRecoveryRequired(err) {
			wake(r.recovery)
		}
		delay = retryDelayAfterServe(delay, r.cfg.RetryInitialDelay, r.cfg.RetryMaxDelay, servedFor)
		entry := r.logger.TypedWithFields(logpkg.LogTypeSystem, map[string]any{
			"grpc_status": grpcStatus(err),
			"reason":      grpcReason(err),
			"retry_in":    delay.String(),
		})
		switch {
		case errors.Is(err, errIdentityPending) && current.expiredRenewable(r.now()):
			expired := r.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
				"cluster_id": current.ClusterID,
				"expired_at": current.CertificateExpires.UTC().Format(time.RFC3339),
				"retry_in":   delay.String(),
			})
			const message = "Remote-agent certificate expired; waiting for the credential writer to renew it"
			if current.CertificateExpires.Equal(reportedExpiry) {
				expired.Info(message)
			} else {
				reportedExpiry = current.CertificateExpires
				expired.Warn(message)
			}
		case errors.Is(err, errIdentityPending):
			entry.Info("Remote-agent waiting for the credential writer to persist an identity")
		default:
			entry.Warn("Remote-agent reconciliation failed")
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-r.identityWake:
			timer.Stop()
			continue
		case <-timer.C:
		}
		delay = nextRetryDelay(delay, r.cfg.RetryMaxDelay)
	}
}

// A long-lived established lifecycle session must not inherit backoff from
// failures that preceded it; setup failures and short sessions retain it.
func retryDelayAfterServe(current, initial, maximum, servedFor time.Duration) time.Duration {
	if servedFor >= maximum {
		return initial
	}
	return current
}

func (r *runtime) bootstrap(ctx context.Context, base identity) (identity, error) {
	token, err := readEnrollmentToken(r.cfg.EnrollmentTokenFile)
	if err != nil {
		return identity{}, err
	}
	client, err := dialGateway(r.cfg, nil)
	if err != nil {
		return identity{}, err
	}
	defer client.close()
	selected, err := client.bootstrap(ctx, token, r.fingerprint, r.cfg.DisplayName, base)
	if err != nil {
		return identity{}, err
	}
	if err := r.persist(ctx, base, selected); err != nil {
		return identity{}, fmt.Errorf("persist bootstrapped identity: %w", err)
	}
	r.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
		"cluster_id": selected.ClusterID,
	}).Info("Remote-agent identity bootstrapped")
	return selected, nil
}

func recoverIdentityAfterFailure(
	ctx context.Context,
	current identity,
	cause error,
	now time.Time,
	bootstrap func(context.Context, identity) (identity, error),
) (identity, error) {
	if !current.hasCertificate(now) || !identityRecoveryRequired(cause) {
		return identity{}, cause
	}
	recovered, err := bootstrap(ctx, current)
	if err != nil {
		return identity{}, fmt.Errorf("recover remote-agent identity after %s: %w", grpcStatus(cause), err)
	}
	return recovered, nil
}

func identityRecoveryRequired(err error) bool {
	switch status.Code(err) {
	case codes.Unauthenticated, codes.FailedPrecondition:
		return true
	case codes.Unavailable:
		message := strings.ToLower(err.Error())
		if !strings.Contains(message, "authentication handshake failed") {
			return false
		}
		return strings.Contains(message, "bad certificate") ||
			strings.Contains(message, "unknown certificate authority") ||
			strings.Contains(message, "certificate signed by unknown authority") ||
			strings.Contains(message, "certificate required")
	default:
		return false
	}
}

// serveIdentity keeps this replica's control stream up with one identity and
// hands the identity to the tunnel, whose connections outlive it: a renewal
// brings new connections before the old ones stop (tunnel_client.go). It
// re-reads the Secret when the local writer reports a change and when the
// certificate reaches its renewal deadline: renewal keeps the identity
// revision and lifecycle generation, so the old certificate stays valid
// meanwhile and no steady polling is needed. The control stream reopens on its
// own when only its gateway replica went away (keepLifecycle).
func (r *runtime) serveIdentity(ctx context.Context, current identity) (servedFor time.Duration, err error) {
	if r.tunnels != nil {
		r.tunnels.adopt(current)
	}
	client, err := dialGateway(r.cfg, &current)
	if err != nil {
		return 0, err
	}
	defer client.close()
	watchCtx, cancelWatch := context.WithCancel(ctx)
	defer cancelWatch()
	watchErrors := make(chan error, 1)
	watchReady := make(chan struct{}, 1)
	go r.keepLifecycle(watchCtx, client, current, watchReady, watchErrors)
	return r.superviseIdentity(ctx, current, watchReady, watchErrors)
}

// superviseIdentity watches one served identity until its stream ends or the
// persisted identity changes. Split from serveIdentity so the reload and
// spread-adoption logic is testable without a gateway.
func (r *runtime) superviseIdentity(
	ctx context.Context,
	current identity,
	watchReady <-chan struct{},
	watchErrors <-chan error,
) (servedFor time.Duration, err error) {
	var servingStarted time.Time
	defer func() {
		servedFor = establishedServeDuration(r.now(), servingStarted)
	}()
	reloadTimer := time.NewTimer(nextDelay(r.now(), r.certificateRenewalDeadline(current)))
	defer reloadTimer.Stop()
	reloadDelay := r.cfg.RetryInitialDelay
	// switchAt fires once a renewed identity is due to be adopted; nil until
	// then, so the select case blocks.
	var switchAt <-chan time.Time
	var switchTimer *time.Timer
	defer func() {
		if switchTimer != nil {
			switchTimer.Stop()
		}
	}()
	schedule := func(delay time.Duration) bool {
		if delay == 0 {
			return true
		}
		if switchTimer == nil {
			switchTimer = time.NewTimer(delay)
			switchAt = switchTimer.C
		}
		return false
	}
	for {
		select {
		case <-ctx.Done():
			return 0, nil
		case <-watchReady:
			servingStarted = r.now()
		case err := <-watchErrors:
			return 0, err
		case <-switchAt:
			return 0, errIdentityRotated
		case <-r.identityWake:
			if delay, changed := r.persistedIdentitySwitch(ctx, current); changed && schedule(delay) {
				return 0, errIdentityRotated
			}
		case <-reloadTimer.C:
			delay, changed := r.persistedIdentitySwitch(ctx, current)
			if changed {
				if schedule(delay) {
					return 0, errIdentityRotated
				}
				continue
			}
			// The writer has not renewed yet; keep serving on the still-valid
			// certificate and look again with backoff.
			reloadTimer.Reset(reloadDelay)
			reloadDelay = nextRetryDelay(reloadDelay, r.cfg.RetryMaxDelay)
		}
	}
}

// persistedIdentitySwitch reports whether the Secret holds a different,
// usable identity and after what delay to adopt it. A failed read keeps the
// current one.
func (r *runtime) persistedIdentitySwitch(ctx context.Context, current identity) (time.Duration, bool) {
	persisted, err := r.identities.load(ctx)
	if err != nil || !persisted.hasCertificate(r.now()) || persisted.sameCredential(current) {
		return 0, false
	}
	return renewalSwitchDelay(current, persisted, r.now(), r.cfg.RenewalSwitchSpread, r.switchJitter), true
}

// renewalSwitchDelay spreads the adoption of a renewed certificate across
// replicas: a renewal keeps the identity revision and lifecycle generation and
// the old leaf stays valid, so each replica reopens its control stream at a
// random point within the spread (capped by half the old leaf's remaining
// validity) instead of all at once. Any other change (recovery, re-enrollment)
// means the old identity is being rejected: adopt it at once.
func renewalSwitchDelay(current, persisted identity, now time.Time, spread time.Duration, jitter func(time.Duration) time.Duration) time.Duration {
	if persisted.InstallationID != current.InstallationID || persisted.ClusterID != current.ClusterID ||
		persisted.IdentityRevision != current.IdentityRevision || persisted.LifecycleGeneration != current.LifecycleGeneration {
		return 0
	}
	window := spread
	if remaining := current.CertificateExpires.Sub(now) / 2; remaining < window {
		window = remaining
	}
	if window <= 0 || jitter == nil {
		return 0
	}
	return jitter(window)
}

func establishedServeDuration(now, started time.Time) time.Duration {
	if started.IsZero() {
		return 0
	}
	return now.Sub(started)
}

// certificateRenewalDeadline is the gateway's renew_after (two thirds of the
// validity; derived from the leaf after bootstrap). Renewing then, and not just
// before the end, lets the identity survive an outage of the hub of up to a
// third of the TTL with no help at all; a longer one needs the
// renewal after expiry.
func (r *runtime) certificateRenewalDeadline(current identity) time.Time {
	return current.CertificateRenewAfter
}

// renewAndSave is a writer operation. Like bootstrap and publish it holds a
// gateway connection only for the call, so each replica keeps exactly one
// long-lived control connection (its serve loop's).
func (r *runtime) renewAndSave(ctx context.Context, current identity) (identity, error) {
	client, err := dialGateway(r.cfg, &current)
	if err != nil {
		return identity{}, err
	}
	defer client.close()
	selected, err := client.renew(ctx, current)
	if err != nil {
		return identity{}, err
	}
	if err := r.persist(ctx, current, selected); err != nil {
		return identity{}, fmt.Errorf("persist renewed identity: %w", err)
	}
	r.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
		"cluster_id": current.ClusterID,
	}).Info("Remote-agent certificate renewed")
	return selected, nil
}

// renewExpiredAndSave is the writer operation for an identity whose certificate
// expired: it proves the stored key to the gateway and persists the
// new certificate. The trust epoch and the key stay the same.
func (r *runtime) renewExpiredAndSave(ctx context.Context, current identity) (identity, error) {
	client, err := dialGateway(r.cfg, nil)
	if err != nil {
		return identity{}, err
	}
	defer client.close()
	selected, err := client.renewExpired(ctx, current, r.fingerprint)
	if err != nil {
		return identity{}, err
	}
	if err := r.persist(ctx, current, selected); err != nil {
		return identity{}, fmt.Errorf("persist identity renewed after expiry: %w", err)
	}
	r.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
		"cluster_id":  current.ClusterID,
		"expired_for": r.now().Sub(current.CertificateExpires).Truncate(time.Second).String(),
	}).Info("Remote-agent certificate renewed after expiry")
	return selected, nil
}

// persist writes an identity the gateway has already issued. It outlives the
// Lease tenure (bounded by the RPC timeout): losing the Lease between the RPC
// and the write would otherwise discard a credential the hub now expects.
func (r *runtime) persist(ctx context.Context, base, selected identity) error {
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.cfg.RPCTimeout)
	defer cancel()
	return r.identities.save(saveCtx, base, selected)
}

func (r *runtime) publishWithIdentity(ctx context.Context, current identity) (accessCredential, uint64, error) {
	client, err := dialGateway(r.cfg, &current)
	if err != nil {
		return accessCredential{}, 0, err
	}
	defer client.close()
	credential, err := r.requestAccessCredential(ctx)
	if err != nil {
		return accessCredential{}, 0, err
	}
	response, err := client.publish(ctx, credential)
	if err != nil {
		return accessCredential{}, 0, err
	}
	if response.GetClusterId() != current.ClusterID || response.GetIdentityRevision() != current.IdentityRevision || response.GetLifecycleGeneration() != current.LifecycleGeneration || response.GetAccessRevision() == 0 {
		return accessCredential{}, 0, fmt.Errorf("gateway returned a mismatched access credential binding")
	}
	return credential, response.GetAccessRevision(), nil
}

// requestAccessCredential asks for a token without audiences: the API server
// then issues it for its own default audiences (--api-audiences), which it
// always accepts. A fixed audience broke every provider whose API server
// accepts only its issuer, such as GKE. The audience published to
// the hub is the first one the API server filled into the response, its
// issuer by convention. The hub stores it and compares it across
// publications: a change is a credential replacement, not a routine renewal,
// and closes the cluster's tunneled streams. The first audience keeps the
// value agents published before (k3s reports
// "https://kubernetes.default.svc.cluster.local,k3s"), so upgrading the agent
// stays a routine renewal.
func (r *runtime) requestAccessCredential(ctx context.Context) (accessCredential, error) {
	expirationSeconds := int64(r.cfg.TokenTTL / time.Second)
	rpcCtx, cancel := context.WithTimeout(ctx, r.cfg.RPCTimeout)
	defer cancel()
	response, err := r.kube.CoreV1().ServiceAccounts(r.namespace).CreateToken(
		rpcCtx,
		r.cfg.AccessServiceAccount,
		&authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{
			ExpirationSeconds: &expirationSeconds,
		}},
		metav1.CreateOptions{},
	)
	if err != nil {
		return accessCredential{}, fmt.Errorf("request access ServiceAccount token: %w", err)
	}
	if response.Status.Token == "" || !response.Status.ExpirationTimestamp.Time.After(r.now().Add(time.Minute)) {
		return accessCredential{}, fmt.Errorf("TokenRequest returned an empty or too-short credential")
	}
	if len(response.Spec.Audiences) == 0 || response.Spec.Audiences[0] == "" {
		return accessCredential{}, fmt.Errorf("TokenRequest returned no audiences")
	}
	audience := response.Spec.Audiences[0]
	apiHost, apiPort, err := kubernetesAPIAddress(r.restConfig.Host)
	if err != nil {
		return accessCredential{}, err
	}
	caPEM, err := os.ReadFile(r.cfg.ServiceAccountCAFile)
	if err != nil {
		return accessCredential{}, fmt.Errorf("read Kubernetes API CA: %w", err)
	}
	return accessCredential{
		APIHost: apiHost, APIPort: apiPort, TLSServerName: r.cfg.KubernetesTLSServerName,
		CABundlePEM: caPEM, BearerToken: response.Status.Token,
		ExpiresAt: response.Status.ExpirationTimestamp.Time, Audience: audience,
	}, nil
}

// keepLifecycle holds the control stream of one served identity open.
// An end the gateway gives this identity — refused, revoked, recovered
// elsewhere, another CA key, the registration gone, an answer for a different
// identity — ends serving it: result gets the error, and the caller recovers.
// Any other end — the gateway replica holding the stream restarted or was
// evicted, a rollout, a network blip — costs only the stream: it is reopened
// with backoff while the tunnel keeps its connections to the other replicas.
// Access is still enforced by every replica from its own registry watch, not
// by this stream. ready fires once, on the first answer.
func (r *runtime) keepLifecycle(ctx context.Context, client *gatewayClient, current identity, ready chan<- struct{}, result chan<- error) {
	delay := r.cfg.RetryInitialDelay
	announced := false
	for {
		answered, err := r.watchLifecycle(ctx, client, current, func() {
			if !announced {
				announced = true
				ready <- struct{}{}
			}
		})
		if ctx.Err() != nil {
			return
		}
		if lifecycleEndsServing(err) {
			result <- err
			return
		}
		if answered {
			delay = r.cfg.RetryInitialDelay
		}
		r.logger.TypedWithFields(logpkg.LogTypeSystem, map[string]any{
			"grpc_status": grpcStatus(err),
			"reason":      grpcReason(err),
			"retry_in":    delay.String(),
		}).Warn("Remote-agent control stream ended; reopening it while the tunnels stay up")
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		delay = nextRetryDelay(delay, r.cfg.RetryMaxDelay)
	}
}

var errLifecycleIdentityChanged = errors.New("agent lifecycle watch changed the durable identity")

// watchLifecycle runs one control stream until it ends; answered reports
// whether the gateway answered on it at all.
func (r *runtime) watchLifecycle(ctx context.Context, client *gatewayClient, current identity, onAnswer func()) (answered bool, err error) {
	// The tunnel protocol tells the hub this agent is not one it must ask to
	// upgrade.
	stream, err := client.client.WatchLifecycle(ctx, &agentv1.WatchLifecycleRequest{
		InstanceId: r.instanceID, TunnelProtocol: tunnelwire.ProtocolVersion,
	})
	if err != nil {
		return false, fmt.Errorf("open agent lifecycle watch: %w", err)
	}
	for {
		response, err := stream.Recv()
		if err != nil {
			return answered, fmt.Errorf("agent lifecycle watch ended: %w", err)
		}
		if response.GetClusterId() != current.ClusterID || response.GetIdentityRevision() != current.IdentityRevision || response.GetLifecycleGeneration() != current.LifecycleGeneration {
			return answered, errLifecycleIdentityChanged
		}
		if !answered {
			answered = true
			onAnswer()
		}
	}
}

// lifecycleEndsServing reports a control-stream end that the gateway gave this
// identity, as opposed to an end of the stream's transport or replica. The
// codes follow package enrollment's mapping: Unauthenticated (certificate not
// current), FailedPrecondition (lifecycle epoch or CA key changed, identity
// conflict, installation removed), NotFound (registration deleted),
// InvalidArgument; plus a TLS handshake that refused the certificate.
// Unavailable (replica shutting down, not ready), Aborted (this instance's
// own stream replaced), ResourceExhausted and transport errors only reopen
// the stream.
func lifecycleEndsServing(err error) bool {
	if errors.Is(err, errLifecycleIdentityChanged) || identityRecoveryRequired(err) {
		return true
	}
	switch status.Code(err) {
	case codes.NotFound, codes.InvalidArgument:
		return true
	default:
		return false
	}
}

func readNamespace(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read pod namespace: %w", err)
	}
	namespace := strings.TrimSpace(string(raw))
	if errors := validation.IsDNS1123Label(namespace); len(errors) > 0 {
		return "", fmt.Errorf("pod namespace is invalid: %s", strings.Join(errors, "; "))
	}
	return namespace, nil
}

func kubernetesAPIAddress(raw string) (string, uint32, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" {
		return "", 0, fmt.Errorf("in-cluster Kubernetes API address must be an https origin")
	}
	host := parsed.Hostname()
	if host == "" {
		return "", 0, fmt.Errorf("in-cluster Kubernetes API host is empty")
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	parsedPort, err := strconv.ParseUint(port, 10, 16)
	if err != nil || parsedPort == 0 {
		return "", 0, fmt.Errorf("in-cluster Kubernetes API port is invalid")
	}
	if net.ParseIP(host) == nil && len(validation.IsDNS1123Subdomain(host)) > 0 {
		return "", 0, fmt.Errorf("in-cluster Kubernetes API host is invalid")
	}
	return host, uint32(parsedPort), nil
}

func nextDelay(now, deadline time.Time) time.Duration {
	delay := deadline.Sub(now)
	if delay < time.Second {
		return time.Second
	}
	return delay
}
