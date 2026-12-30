// Package agenttunnel is the tunnel gateway's side of the agent tunnel:
// every agent keeps one mTLS gRPC connection to every ready
// gateway replica, and Scout one to every replica; each connection of Scout
// to an agent cluster's Kubernetes API is a Dial stream from Scout joined with
// a Data stream from the agent. HTTP/2 flow control per stream keeps a slow
// reader from holding anything but its own stream.
//
// The agent's control channel (bootstrap, renewal, WatchLifecycle) lives on its
// own listener.
//
// CONTINUITY. An established stream is closed only by its ends, by the death
// of its transport, by a security event (revoke, recovery, another agent CA
// key, the registration's removal, its certificate's expiry), by the stall
// bound, or by the replica's drain window. Timeouts bound only the opening:
// the handshake, Hello, the dial's ack and connect. Planned events go new
// before old: a renewed agent certificate brings a new connection before the
// old one stops taking dials (registry agent_sessions.go), TLS material is
// read again for every handshake, and a stopping replica drains (Drain).
package agenttunnel

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

type identityStore interface {
	AuthenticateAgentCertificate(context.Context, *x509.Certificate) (registry.AgentPrincipal, registry.Registration, error)
	ActivateAgentTunnel(context.Context, registry.AgentPrincipal, string, string) (registry.Registration, error)
	SetAgentUpgradeRequired(ctx context.Context, clusterID string, required bool) (bool, error)
	SetAgentDisplayName(ctx context.Context, clusterID, name string, startedAt int64) (bool, error)
}

type sessionCoordinator interface {
	AdmitTunnel(context.Context, registry.AgentPrincipal, string, registry.AgentSessionRecheck) (*registry.AgentSession, error)
	HoldsTunnel(clusterID, instanceID, serial, publicKeyHash string) bool
}

// Gateway is one replica's agent tunnel.
type Gateway struct {
	cfg        agentconfig.GatewayTunnelConfig
	gateway    agentconfig.GatewayConfig
	enrollment agentconfig.AgentEnrollmentConfig
	replicaID  string
	store      identityStore
	sessions   sessionCoordinator
	live       *registry.LiveRegistry
	logger     *logpkg.Logger
	now        func() time.Time

	table    *connTable
	finished pairBytes // bytes of the pairs that ended (metrics.go)
	names    sync.Map  // cluster id → display name of the admitted agents (metrics.go)
	replicas *replicaCount
	draining atomic.Bool
	drain    chan struct{} // closed when the drain starts
	// lastSummary is the time of the last trouble summary; touched only by
	// the sweep goroutine.
	lastSummary time.Time
}

// New validates the settings and builds the replica's tunnel; the servers
// are built by AgentServer and ScoutServer.
func New(gateway agentconfig.GatewayConfig, enrollment agentconfig.AgentEnrollmentConfig, store identityStore, sessions sessionCoordinator, live *registry.LiveRegistry, logger *logpkg.Logger) (*Gateway, error) {
	if !gateway.Tunnel.Enabled || store == nil || sessions == nil || live == nil || logger == nil {
		return nil, errors.New("an enabled tunnel config, store, sessions, live registry, and logger are required")
	}
	if err := gateway.Validate(agentconfig.ProcessRoleTunnelGateway); err != nil {
		return nil, err
	}
	for name, value := range map[string]string{
		"agent server certificate": enrollment.BootstrapTLSCertFile,
		"agent server key":         enrollment.BootstrapTLSKeyFile,
		"agent CA":                 enrollment.AgentCACertFile,
	} {
		if value == "" {
			return nil, fmt.Errorf("%s file is required", name)
		}
	}
	g := &Gateway{
		cfg: gateway.Tunnel, gateway: gateway, enrollment: enrollment, replicaID: ReplicaID(),
		store: store, sessions: sessions, live: live, logger: logger, now: time.Now,
		drain: make(chan struct{}),
	}
	g.table = newConnTable(g.cfg.MaxStreamsPerAgentConnection, g.cfg.MaxStreamsPerReplica, g.now)
	g.replicas = newReplicaCount(g.cfg.ReplicasAddress, g.announceReplicas)
	return g, nil
}

// ReplicaID is this replica's identity: the Pod name, unique among the
// replicas. Agents hold one connection per replica ID, and the census names
// replicas by it.
func ReplicaID() string {
	id, err := os.Hostname()
	if err != nil || id == "" {
		return "scout-tunnel-gateway"
	}
	return id
}

// ReadyReplicas is the ready replica count announced to agents (census).
func (g *Gateway) ReadyReplicas() int { return g.replicas.current() }

// ClusterCounters reports the clusters' stalls and unfit connections
// (census).
func (g *Gateway) ClusterCounters() []registry.TunnelClusterCounters {
	return g.clusterCounters(g.now())
}

var _ registry.TunnelReplicaReporter = (*Gateway)(nil)

// RunBackground counts the replicas and sweeps the pairs until ctx ends.
func (g *Gateway) RunBackground(ctx context.Context) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.replicas.run(ctx)
	}()
	g.runSweep(ctx)
	<-done
}

// announceReplicas wakes every connection's sender to announce the count.
func (g *Gateway) announceReplicas() {
	g.logger.TypedWithFields(logpkg.LogTypeGRPC, map[string]any{"ready_replicas": g.replicas.current()}).
		Info("Gateway replica count changed; announcing it to agents")
	for _, conn := range g.table.connections() {
		select {
		case conn.replicasChanged <- struct{}{}:
		default:
		}
	}
}

// drainSignal is closed when the drain starts.
func (g *Gateway) drainSignal() <-chan struct{} { return g.drain }

// BeginDrain stops taking new agent connections and dials, and tells every
// agent so; established streams go on. Idempotent.
func (g *Gateway) BeginDrain() {
	if g.draining.Swap(true) {
		return
	}
	close(g.drain)
	active, _ := g.table.idleSignal()
	g.logger.TypedWithFields(logpkg.LogTypeGRPC, map[string]any{"streams": active, "window": g.cfg.DrainTimeout.String()}).
		Info("Agent tunnel draining: new dials go to other replicas; established streams may finish within the window")
}

// WaitDrained waits until no stream is joined or being opened, the drain
// window passes, or ctx ends.
func (g *Gateway) WaitDrained(ctx context.Context) {
	timer := time.NewTimer(g.cfg.DrainTimeout)
	defer timer.Stop()
	for {
		active, idle := g.table.idleSignal()
		if active == 0 {
			return
		}
		select {
		case <-idle:
		case <-timer.C:
			g.logger.TypedWithFields(logpkg.LogTypeGRPC, map[string]any{"streams": active}).
				Info("Agent tunnel drain window over; closing the remaining streams")
			return
		case <-ctx.Done():
			return
		}
	}
}

// CloseConnections ends every agent connection (the last drain step).
func (g *Gateway) CloseConnections() {
	for _, conn := range g.table.connections() {
		conn.cancel(errGatewayStopping)
	}
}
