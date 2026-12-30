// portforward.go is hub port-forward's control plane in a VorPilot Server process:
// Extension implements app.PortForwardProvider and builds what the
// core's App starts before ClusterManager and stops after the sessions.
//
//   - scout-pf role: the authority client, the fail-closed policy cache, the
//     consumer and the lease touch loop, and remote port-forward with that
//     authority and cache;
//   - default role: remote port-forward without an authority (the chart
//     refuses portForward.enabled=false in VorPilot Server:
//     vorpf cannot reach a main-Scout session behind the perimeter, so in a
//     chart deployment scout-pf serves it) — and, on the leader where
//     portForward.authority.enabled, the authority service and its private
//     listener;
//   - the tunnel gateway and an embedded Scout: nothing — remote port-forward
//     stays disabled. (Server CE is the open core's own Scout,
//     which has no hub port-forward; an unlicensed scout-pf of this binary is
//     refused in Prepare.)
//
// Remote port-forward is the remote session manager (remotepf, installed as
// the session manager's owner of external sessions) and the remote service
// SessionService routes remote calls to (remoteportforward), both built here;
// the consumer and the touch loop drive the manager. Its settings
// (SCOUT_PF_*, pfconfig) are read from the process environment by Prepare
// (loadPortForwardSettings), not by the core's config.Load: a malformed or
// invalid one refuses to build the App before anything is allocated, on the
// main Scout and scout-pf only. Wire merges the Admins area rows of those
// settings into the registry (admin_vars.go); on scout-pf the runtime adds its
// readiness to the core's readiness registrar (/readyz/port-forward): the
// health server on SCOUT_HEALTH_PORT, which the chart sets, so the probe needs
// no debug server; on the main Scout /readyz/leader goes to the same
// registrar (leader_readiness.go). The role itself is VorPilot Server's (pfconfig.Role,
// claimed through Extension.BuildsApp).
package hub

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/pfauthority"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/enterprise/pftoken"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
	"vortilis.com/vorpilot/internal/enterprise/remoteportforward"
)

var (
	_ app.PortForwardProvider = Extension{}
	// The license is the authority policy's entitlement (seats, port-forward,
	// the deployment block).
	_ pfauthority.Entitlement = (*licensingLicense)(nil)
)

// PortForward implements app.PortForwardProvider.
func (Extension) PortForward(deps app.PortForwardDeps) (app.PortForwardRuntime, error) {
	cfg := deps.Config
	if cfg == nil || deps.Sessions == nil || deps.SessionService == nil {
		return nil, fmt.Errorf("incomplete port-forward dependencies")
	}
	// The tunnel gateway never builds an App today (scoutmain hands it to
	// gateway.Run); the check keeps it closed if that changes. An unlicensed
	// scout-pf in a cluster never gets here: Prepare refuses it.
	if cfg.Embedded || agentconfig.IsTunnelGatewayRole(cfg) {
		return noPortForward{}, nil
	}
	in := instanceOf(deps.Instance)
	if in == nil || in.portForward == nil {
		// Prepare builds the instance on every role that gets here.
		return nil, fmt.Errorf("hub port-forward settings were not loaded: the extension prepared no instance")
	}
	runtime, err := buildPortForwardRuntime(hubPortForwardDeps{PortForwardDeps: deps, inClusterEnv: in.inCluster},
		in.portForward.settings)
	if err != nil {
		return nil, err // never a typed nil in the interface
	}
	if pfconfig.IsRole(cfg) && deps.Readiness != nil {
		deps.Readiness.ConfigureReadiness("port-forward", runtime.Readiness)
	}
	// The leader's readiness rides on the same registrar (leader_readiness.go).
	configureLeaderReadiness(cfg, deps.Readiness, deps.Instance)
	return runtime, nil
}

// portForwardSettings are hub port-forward's SCOUT_PF_*, loaded and validated
// by Prepare before anything is allocated, with their Admins area rows.
type portForwardSettings struct {
	settings  pfconfig.Config
	adminVars []adminvars.Row
}

// loadPortForwardSettings reads SCOUT_PF_* from the process environment and
// validates them for role. A config built in code may leave the role empty,
// which config.Load reads as the default role, and so does this.
func loadPortForwardSettings(role config.ProcessRole) (*portForwardSettings, error) {
	if role == "" {
		role = config.ProcessRoleDefault
	}
	env := config.ProcessEnv()
	settings, err := pfconfig.Load(env)
	if err != nil {
		return nil, err
	}
	if err := settings.Validate(role); err != nil {
		return nil, err
	}
	return &portForwardSettings{settings: *settings, adminVars: settings.AdminVariables(env)}, nil
}

// noPortForward is the runtime where hub port-forward does not apply: nothing
// runs.
type noPortForward struct{}

func (noPortForward) Start(context.Context) <-chan error { return nil }
func (noPortForward) Stop()                              {}

// portForwardRuntime is the control plane of one App: cache, client and
// consumer on scout-pf; authority service and server on the default role.
type portForwardRuntime struct {
	runtime   pfconfig.Config
	manager   *remotepf.Manager
	cache     *pfauthority.Cache
	client    *pfauthority.Client
	consumer  *pfauthority.Consumer
	touches   *authorityReport // scout-pf only, as the consumer
	authority *pfauthority.Service
	server    *pfauthority.Server

	cancel  context.CancelFunc
	done    chan struct{}
	once    sync.Once
	mu      sync.Mutex
	started bool
	readyMu sync.Mutex
	// readyEpoch is the last epoch that completed snapshot+reconcile. It lets
	// readiness distinguish a stale feed from a new snapshot awaiting reconcile.
	readyEpoch string
}

// buildPortForwardRuntime builds the control plane over settings, which the
// caller has validated for this role.
func buildPortForwardRuntime(deps hubPortForwardDeps, settings pfconfig.Config) (*portForwardRuntime, error) {
	cfg := deps.Config
	r := &portForwardRuntime{runtime: settings, done: make(chan struct{})}
	instanceID := portForwardInstanceID()

	if pfconfig.IsRole(cfg) {
		authority := settings.Authority
		client, err := pfauthority.NewClient(
			authority.Address, authority.CAFile, authority.TLSServerName, authority.TokenFile,
			authority.RPCTimeout, authority.PolicyQueueCapacity,
		)
		if err != nil {
			return nil, fmt.Errorf("initialize port-forward authority client: %w", err)
		}
		cache := pfauthority.NewCache(authority.FreshnessTimeout, authority.DisconnectGrace)
		manager, err := installRemotePortForward(deps.PortForwardDeps, settings, instanceID, client, cache)
		if err != nil {
			_ = client.Close()
			return nil, err
		}
		consumer, err := pfauthority.NewConsumer(instanceID, client, cache, manager, manager, manager, authority.HeartbeatInterval)
		if err != nil {
			_ = client.Close()
			return nil, err
		}
		consumer.ReportTo(newAuthorityReport("the policy feed", deps.Log).observe)
		r.touches = newAuthorityReport("the renewal of leases", deps.Log)
		r.manager, r.cache, r.client, r.consumer = manager, cache, client, consumer
		return r, nil
	}

	manager, err := installRemotePortForward(deps.PortForwardDeps, settings, instanceID, nil, nil)
	if err != nil {
		return nil, err
	}
	r.manager = manager
	if !settings.Authority.Enabled {
		return r, nil
	}
	parts := partsOf(deps.Instance)
	if parts == nil || parts.leases == nil || deps.InCluster == nil {
		return nil, fmt.Errorf("enabled port-forward authority requires in-cluster leadership and TokenReview client")
	}
	entitlement, err := portForwardEntitlement(deps.License)
	if err != nil {
		return nil, err
	}
	// The seat TTL is the guard's; an authority runs only where the guard does,
	// the default stands in for a wiring without one.
	seatTTL := oidcconfig.Default().SessionTTL
	if parts.oidcCfg != nil {
		seatTTL = parts.oidcCfg.SessionTTL
	}
	ctx, cancel := context.WithCancel(context.Background())
	policy := pfauthority.NewRuntimePolicy(entitlement, parts.sessions, seatTTL)
	authority := pfauthority.NewService(ctx, policy, settings.Authority.LeaseDuration, settings.Authority.HeartbeatInterval,
		settings.Authority.PolicyQueueCapacity, settings.DataPlane.MaxRemoteSessions)
	server, err := pfauthority.NewServer(settings, authority, parts.leases, deps.InCluster.AuthenticationV1().TokenReviews(), deps.Log)
	if err != nil {
		cancel()
		authority.Close()
		return nil, err
	}
	r.cancel, r.authority, r.server = cancel, authority, server
	return r, nil
}

// installRemotePortForward builds the remote session manager over the App's
// session manager (its owner of external sessions) and installs the remote
// service into SessionService; the instance keeps the manager for the
// visibility closure Wire builds next. authority and cache are nil (untyped)
// on the main Scout, both set on the scout-pf role.
func installRemotePortForward(deps app.PortForwardDeps, settings pfconfig.Config, instanceID string, authority remotepf.PortForwardAuthority, cache remotepf.PolicyCache) (*remotepf.Manager, error) {
	cfg := deps.Config
	manager, err := remotepf.New(deps.Sessions, instanceID, settings, cache, authority)
	if err != nil {
		return nil, fmt.Errorf("initialize remote port-forward: %w", err)
	}
	if err := manager.RegisterMetrics(deps.Metrics, cfg.Metrics.Namespace); err != nil {
		return nil, err
	}
	tokens, err := pftoken.NewTokenManager()
	if err != nil {
		return nil, fmt.Errorf("initialize port-forward capabilities: %w", err)
	}
	service, err := remoteportforward.New(remoteportforward.Config{
		Targets: deps.SessionService.PortForwardTargets(), Manager: manager, Tokens: tokens,
		Role: cfg.ProcessRole, Runtime: settings, InstanceID: instanceID,
		Authority: authority, Cache: cache, OwnerCheck: createdPortForwardCheck(partsOf(deps.Instance)),
	})
	if err != nil {
		return nil, err
	}
	if err := deps.SessionService.SetRemotePortForward(service); err != nil {
		return nil, err
	}
	if in := instanceOf(deps.Instance); in != nil {
		in.remotePF = manager
	}
	return manager, nil
}

// createdPortForwardCheck is remote Create's owner check: the user is not kept
// out meanwhile and lost no group (the
// closer of such sessions, which Wire installs after this). nil parts (no
// instance of this extension) check nothing.
func createdPortForwardCheck(parts *authParts) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		if parts == nil {
			return nil
		}
		return parts.createdRefusal(ctx, "port-forward")
	}
}

// portForwardEntitlement is the authority policy's view of the license: none
// without one (port-forward is not allowed), an error for a license that is
// not this extension's — that would be a wiring bug, not "no license".
func portForwardEntitlement(license app.License) (pfauthority.Entitlement, error) {
	if license == nil {
		return nil, nil
	}
	entitlement, ok := license.(pfauthority.Entitlement)
	if !ok {
		return nil, fmt.Errorf("the license %T carries no port-forward entitlement", license)
	}
	return entitlement, nil
}

// portForwardInstanceID names this process to the authority: the pod, else the
// host.
func portForwardInstanceID() string {
	if id := strings.TrimSpace(os.Getenv("POD_NAME")); id != "" {
		return id
	}
	if host, _ := os.Hostname(); host != "" {
		return host
	}
	return "scout"
}

// Start implements app.PortForwardRuntime; the App calls it once.
func (r *portForwardRuntime) Start(parent context.Context) <-chan error {
	if r.server == nil && r.consumer == nil {
		close(r.done)
		return nil
	}
	r.mu.Lock()
	r.started = true
	r.mu.Unlock()
	errs := make(chan error, 1)
	ctx, cancel := context.WithCancel(parent)
	previousCancel := r.cancel
	r.cancel = func() {
		cancel()
		if previousCancel != nil {
			previousCancel()
		}
	}
	var workers sync.WaitGroup
	if r.server != nil {
		workers.Add(1)
		go func() {
			defer workers.Done()
			if err := r.server.Start(ctx); err != nil && ctx.Err() == nil {
				select {
				case errs <- err:
				default:
				}
			}
		}()
	}
	if r.consumer != nil {
		workers.Add(2)
		go func() { defer workers.Done(); r.consumer.Run(ctx) }()
		go func() { defer workers.Done(); r.touchLoop(ctx) }()
	}
	go func() {
		workers.Wait()
		close(r.done)
	}()
	return errs
}

// touchLoop renews the leases of the remote sessions at TouchInterval.
func (r *portForwardRuntime) touchLoop(ctx context.Context) {
	ticker := time.NewTicker(r.runtime.Authority.TouchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			epoch, _ := r.cache.Cursor()
			if epoch == "" {
				continue // no feed yet: there is nothing to renew against
			}
			callCtx, cancel := context.WithTimeout(ctx, r.runtime.Authority.RPCTimeout)
			err := r.manager.TouchPortForwards(callCtx, epoch)
			cancel()
			if ctx.Err() == nil {
				r.touches.observe(err)
			}
		}
	}
}

// Stop implements app.PortForwardRuntime: idempotent, safe before Start; it
// waits for the workers at most JoinTimeout.
func (r *portForwardRuntime) Stop() {
	r.once.Do(func() {
		r.mu.Lock()
		started := r.started
		r.mu.Unlock()
		if r.cancel != nil {
			r.cancel()
		}
		if r.server != nil {
			r.server.Stop()
		}
		if r.authority != nil {
			r.authority.Close()
		}
		if r.client != nil {
			_ = r.client.Close()
		}
		if started {
			select {
			case <-r.done:
			case <-time.After(r.runtime.DataPlane.JoinTimeout):
			}
		}
	})
}

// Readiness answers scout-pf's /readyz/port-forward: the authority state of the
// runtime. The codes are stable and carry nothing secret (the chart's readiness
// probe reads them). ClusterManager is not part of it: scout-pf never starts it
// (instance.StartsClusterManager). Nor is the license: port-forward works
// without one, and a pod that waited for it would keep `helm install --wait`
// from finishing.
func (r *portForwardRuntime) Readiness() string {
	if r.cache == nil {
		return "PF_CONFIG_INVALID"
	}
	epoch, _ := r.cache.Cursor()
	r.readyMu.Lock()
	defer r.readyMu.Unlock()
	if r.cache.Fresh(time.Now()) {
		r.readyEpoch = epoch
		return "READY"
	}
	if epoch == "" || r.readyEpoch == epoch {
		return "PF_AUTHORITY_STALE"
	}
	return "PF_RECONCILE_REQUIRED"
}
