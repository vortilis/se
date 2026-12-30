// auth.go builds the per-App leader election and OIDC guard of VorPilot Server:
//   - leader election (LeaseManager) on a main Scout inside a cluster, not
//     embedded — this extension's decision (electsLeader): the replicas share
//     the leader-only work, and ClusterManager starts on the leader
//     ("cluster-health", Wire) instead of by the core;
//   - with an OIDC guard (a licensed standalone Scout): the verifier, the
//     session registry (introspection, seats) with its stream gate,
//     which HubSessionService answers the caller's session from;
//   - the links of the core's public chain: scout-pf's allowlist
//     and leader routing before the deployment policy; the OIDC guard, session
//     enforcement and the stream gate after it, with the policy's block
//     tearing in-flight streams down; the guard tells the sessions' groups
//     (sessiongroups.go) the token's groups it let in, and
//     a new exec session whose owner lost a group meanwhile is taken back.
//
// Lifecycle: Prepare builds the parts (leader election is not started; the
// session registry's cleanup and the verifier run until closed), the runtime
// starts leader election last in Start (a replica campaigns once its pod is
// Ready), steps down from it on the shutdown signal (BeginShutdown, before the
// shutdown delay) and stops everything in Stop; Release is the
// construction-error path.
package hub

import (
	"context"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	k8sclient "k8s.io/client-go/kubernetes"

	scoutv1 "vortilis.com/vorpilot/gen/go/scout/v1"

	"vortilis.com/vorpilot/internal/enterprise/leaderconfig"
	"vortilis.com/vorpilot/internal/enterprise/leadership"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/enterprise/rpcpolicy"
	"vortilis.com/vorpilot/internal/kubernetes"
	"vortilis.com/vorpilot/internal/server"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// authParts are the instance's leader election and OIDC guard. Every field
// may be nil: leases without leader election, the rest without an OIDC guard.
type authParts struct {
	// portForwardRole: scout-pf, whose chain opens with its allowlist.
	portForwardRole bool
	oidcCfg         *oidcconfig.Config // the guard's settings; nil without a guard
	perimeter       bool               // an OIDC perimeter fronts this Scout (report-only)
	leases          *leadership.LeaseManager
	verifier        *oidc.Verifier
	sessions        *oidc.SessionRegistry
	streams         *oidc.StreamGate
	// groups is the UserGroups source the guard takes users' groups from;
	// nil (the interface) without one.
	groups oidc.GroupsSource
	// sessionGroups closes the sessions of users who lost a group
	// (sessiongroups.go): Wire installs it, after the links that call it
	// were built; nil until then.
	sessionGroups atomic.Pointer[sessionGroups]
	log           *logpkg.Logger

	mu           sync.Mutex
	leaseDone    chan struct{} // guarded by mu: closed when the started election's Start returned
	stopped      bool          // guarded by mu: no Start after Stop
	verifierOnce sync.Once
	sessionsOnce sync.Once
}

// electsLeader reports whether this process runs leader election: a main
// Scout (no dedicated role) inside a cluster, not embedded (Desktop and the
// embedded harnesses never do). scout-pf and the roles that build
// no App do not; the free core inside a cluster is Server CE, one replica.
func electsLeader(deps hubPrepareDeps) bool {
	return deps.Config != nil && deps.Config.IsMainRole() && !deps.Config.Embedded && deps.InCluster != nil
}

// buildAuthParts builds leader election where this process runs it
// (electsLeader) with the timings Prepare loaded, and the OIDC guard where
// Prepare loaded its settings (settings.guard set: the core requires it); on
// error nothing stays open.
func buildAuthParts(deps hubPrepareDeps, settings oidcSettings, timings leaderconfig.Config) (*authParts, error) {
	parts := &authParts{
		portForwardRole: pfconfig.IsRole(deps.Config), oidcCfg: settings.guard, perimeter: settings.perimeter, log: deps.Log,
	}
	if electsLeader(deps) {
		parts.leases = newLeaseManager(timings, deps.InCluster, deps.PodNamespace, deps.Log)
	} else if !deps.Config.IsMainRole() {
		deps.Log.TypedInfof(logpkg.LogTypeSystem, "%s role: leader election and leader labels disabled", deps.Config.ProcessRole)
	}
	if parts.oidcCfg == nil {
		return parts, nil
	}
	verifier, err := oidc.NewVerifier(context.Background(), parts.oidcCfg)
	if err != nil {
		return nil, fmt.Errorf("initialize OIDC verifier: %w", err)
	}
	parts.verifier = verifier
	parts.sessions, parts.streams = newSessionRegistry(parts.oidcCfg, deps.Log)
	return parts, nil
}

// newLeaseManager builds the leader election of this pod (not started).
func newLeaseManager(timings leaderconfig.Config, inCluster k8sclient.Interface, podNamespace string, log *logpkg.Logger) *leadership.LeaseManager {
	podName := replicaName()
	if os.Getenv("POD_NAME") == "" {
		log.TypedWarnf(logpkg.LogTypeSystem, "POD_NAME not set, using hostname %q for leader election identity", podName)
	}
	lm := leadership.NewLeaseManager(inCluster, podNamespace, podName, leadership.LeaseConfig{
		LeaseDuration:          timings.LeaseDuration,
		RenewDeadline:          timings.RenewDeadline,
		RetryPeriod:            timings.RetryPeriod,
		PodLabelTimeout:        timings.PodLabelTimeout,
		LabelReconcileInterval: timings.LabelReconcileInterval,
		// Envoy routes leader calls to the Ready leader pod only: a pod that
		// is not Ready yet must not take the Lease from one that is.
		WaitForPodReady: true,
	}, log)
	log.TypedInfof(logpkg.LogTypeSystem, "LeaseManager initialized (identity=%s, namespace=%s)", podName, podNamespace)
	return lm
}

// newSessionRegistry builds the session registry (token introspection when
// configured) and the stream gate that owns in-flight stream teardown (a
// deployment block, a user kept out, token revocation). Prepare gives the
// registry the policy that says who is kept out (SetAccessSource).
func newSessionRegistry(oidcCfg *oidcconfig.Config, log *logpkg.Logger) (*oidc.SessionRegistry, *oidc.StreamGate) {
	var introspection *oidc.IntrospectionClient
	if oidcCfg.IntrospectionURL != "" {
		introspection = oidc.NewIntrospectionClient(oidcCfg.IntrospectionURL, oidcCfg.IntrospectionTimeout, log)
		// No secret in it: ValidateVerifier refuses a URL with credentials or a query.
		log.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
			"url":     oidcCfg.IntrospectionURL,
			"timeout": oidcCfg.IntrospectionTimeout.String(),
		}).Info("Token introspection enabled")
	}
	registry := oidc.NewSessionRegistry(oidcCfg, introspection, log)
	gate := oidc.NewStreamGate()
	registry.SetStreamGate(gate)
	return registry, gate
}

// clusterStarter is the part of ClusterManager the leader starts.
type clusterStarter interface {
	Start(ctx context.Context) error
}

var _ clusterStarter = (*kubernetes.ClusterManager)(nil)

// registerClusterHealth starts ClusterManager on the leader: its health
// validator and kubeconfig watcher run for the leadership epoch.
func (a *authParts) registerClusterHealth(clusterManager clusterStarter, log *logpkg.Logger) {
	if a.leases == nil {
		return
	}
	a.leases.RunWhenLeader("cluster-health", func(ctx context.Context) {
		if err := clusterManager.Start(ctx); err != nil {
			log.TypedErrorf(logpkg.LogTypeKubernetes, "ClusterManager.Start failed: %v", err)
		}
		// The consumer contract: block until the epoch ends; ClusterManager's
		// goroutines see the same cancellation through Start's context.
		<-ctx.Done()
	})
}

// interceptors are the links of the core's public chain. On scout-pf its
// allowlist comes first (role_gate.go). The policy's block tears every
// in-flight stream down; the stream gate learns the OIDC admin decision for
// the visibility closure (an admin's stream is never closed by it).
func (a *authParts) interceptors(policy server.DeploymentPolicy) server.ExtensionInterceptors {
	var links server.ExtensionInterceptors
	if a.portForwardRole {
		links.BeforePolicyUnary = append(links.BeforePolicyUnary, portForwardRoleUnaryInterceptor())
		links.BeforePolicyStream = append(links.BeforePolicyStream, portForwardRoleStreamInterceptor())
	}
	if a.leases != nil {
		links.BeforePolicyUnary = append(links.BeforePolicyUnary, leadership.LeaderUnaryInterceptor(a.leases))
		links.BeforePolicyStream = append(links.BeforePolicyStream, leadership.LeaderStreamInterceptor(a.leases))
	}
	if a.oidcCfg == nil {
		return links
	}
	oidcCfg, sessions, streams, log := a.oidcCfg, a.sessions, a.streams, a.log
	// A blocked user, or one whose seat was just freed, is refused kubectl's
	// methods like any other: a kick closes kubectl too.
	enforced := func(method string) bool { return !rpcpolicy.IsAlwaysAllowed(method) }
	deploymentBlocked := func() bool { return policy != nil && policy.Blocked() }
	streams.SetAdminResolver(oidcCfg.IsAdmin)
	if policy != nil {
		policy.OnBlocked(func() {
			if count := streams.CancelAll(); count > 0 {
				log.TypedWarnf(logpkg.LogTypeLicensing, "deployment blocked: cancelled %d in-flight stream(s)", count)
			}
		})
	}
	observe := oidc.ObserveTokenGroups(func(user string, groups []string, issuedAt time.Time) {
		a.sessionGroups.Load().observeToken(user, groups, issuedAt)
	})
	links.AuthUnary = []grpc.UnaryServerInterceptor{
		oidc.OIDCUnaryInterceptor(oidcCfg, a.verifier, a.groups, log, observe),
		oidc.StreamGateUnaryInterceptor(sessions.AccessRefusal, enforced, log),
		a.createdExecCheck,
	}
	links.AuthStream = []grpc.StreamServerInterceptor{
		oidc.OIDCStreamInterceptor(oidcCfg, a.verifier, a.groups, log, observe),
		oidc.StreamGateStreamInterceptor(streams, sessions.AccessRefusal, deploymentBlocked, enforced, log),
	}
	links.AccessLog = accessLogPart(log)
	return links
}

// createdExecCheck takes back an exec session created with groups its owner
// lost while it was being created, or by a user an
// administrator kept out meanwhile: the sweep may have run
// before it registered, and its terminal stream opens with the new groups.
// After the guard, so ctx carries the caller's identity.
func (a *authParts) createdExecCheck(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	resp, err := handler(ctx, req)
	if err != nil || info.FullMethod != scoutv1.SessionService_CreateExecSession_FullMethodName {
		return resp, err
	}
	groups := a.sessionGroups.Load()
	if refusal := a.createdRefusal(ctx, "exec session"); refusal != nil {
		if created, ok := resp.(*scoutv1.ExecSessionResponse); ok {
			groups.withdrawExec(created.GetSessionId())
		}
		return nil, refusal
	}
	return resp, nil
}

// createdRefusal is why the session (what: "exec session", "port-forward") the
// caller of ctx just created is taken back; nil when it stays.
func (a *authParts) createdRefusal(ctx context.Context, what string) error {
	if refusal := a.sessions.AccessRefusal(ctx); refusal != nil {
		return refusal
	}
	return a.sessionGroups.Load().checkCreated(ctx, what)
}

// startLeadership runs leader election until ctx ends, from when ready is
// closed (nil: at once); a no-op without election, once started or after stop.
func (a *authParts) startLeadership(ctx context.Context, ready <-chan struct{}) {
	if a.leases == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.leaseDone != nil || a.stopped {
		return
	}
	done := make(chan struct{})
	a.leaseDone = done
	go func() {
		defer close(done)
		if ready != nil {
			select {
			case <-ready:
			case <-ctx.Done():
				return
			}
		}
		a.log.TypedInfo(logpkg.LogTypeSystem, "LeaseManager started (leader election)")
		a.leases.Start(ctx)
	}()
}

// stepDown hands leadership over on the shutdown signal (Runtime.BeginShutdown),
// while this replica still serves through the shutdown delay: the Lease is
// released now instead of when the App's context ends. A follower only leaves
// the election. Leader-only calls that still reach it are refused with the
// x-scout-leader header, and Envoy retries them on another host — they fail
// too until Envoy knows the new leader. No-op without leader election;
// idempotent.
func (a *authParts) stepDown() {
	if a.leases == nil {
		return
	}
	a.leases.StepDown()
}

// stopFront is the start of the App's shutdown: the verifier (no key refresh
// holds a request or the drain), then leader election — it waits until the
// election's Start returned, which waits for every leader-only consumer (the
// catalog epoch, the license validators, the cluster-health consumer). The
// App cancels the context it started with before Shutdown. The wait is on our
// own channel, not LeaseManager.Stop: that one blocks forever without Start
// and races a Start that has not run yet. Idempotent, safe without Start.
func (a *authParts) stopFront() {
	a.closeVerifier()
	a.mu.Lock()
	a.stopped = true
	done := a.leaseDone
	a.mu.Unlock()
	if done != nil {
		<-done
		a.log.TypedInfo(logpkg.LogTypeSystem, "LeaseManager stopped")
	}
}

// stopSessions ends the session registry's cleanup; idempotent.
func (a *authParts) stopSessions() {
	a.sessionsOnce.Do(func() {
		if a.sessions != nil {
			a.sessions.Stop()
			a.log.TypedInfo(logpkg.LogTypeSystem, "SessionRegistry cleanup stopped")
		}
	})
}

func (a *authParts) closeVerifier() {
	a.verifierOnce.Do(func() {
		if a.verifier != nil {
			a.verifier.Close()
			a.log.TypedInfo(logpkg.LogTypeAuth, "OIDC verifier stopped")
		}
	})
}

// release is the construction-error path: leader election never started.
func (a *authParts) release() {
	a.stopFront()
	a.stopSessions()
}
