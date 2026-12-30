// tunnel_client.go is the agent's side of the tunnel: it keeps one
// mTLS gRPC connection to every ready tunnel-gateway replica, and for every
// dial a replica sends it connects to its own Kubernetes API and joins that
// connection with a Data stream (tunnel_connection.go). The hub cannot make it
// connect anywhere else: the API address comes from the in-cluster config.
//
// COVERAGE. The gateway's address is a load balancer, so the agent reaches a
// given replica only by trying: it connects again, one attempt at a time,
// until its current connections cover as many distinct replicas as the
// gateway announces. Each attempt names the replicas it holds (Hello
// held_replicas); a replica it already holds refuses it at once, before any
// API read, and the agent tries again after one to three seconds — longer
// after several refusals in a row. Two attempts in parallel would make each
// other look like duplicates, so there is never more than one.
//
// HANDOVER. A renewed certificate (same trust epoch) is adopted without
// breaking anything: new connections use it, and once a replica welcomes one
// the connection under the old certificate to that replica is told it is
// retiring (Retiring RENEWAL) and closes when its streams end, or when its
// certificate expires. When a replica has no room for the new connection
// (the connection bound: the attempt waits in its queue and gets no answer),
// the old one to a replica not yet covered is closed after a few such
// attempts so the new one gets its slot. Another trust epoch (recovery)
// closes the old connections at once.
//
// REFUSALS. A refused identity is only logged: the lifecycle control channel
// presents the same certificate and decides on recovery. A hub that does not
// speak this protocol is reported once as an Event on the Pod.
//
// READINESS. Ready once it holds current connections to all ready replicas
// but one (to the only one, when there is one), the replica count being the
// largest one announced: a rolling update of the agent then hands the
// dials over before the old Pod stops.
//
// SHUTDOWN. On SIGTERM every connection says Retiring SHUTDOWN, new dials are
// refused, and the open streams get the drain window to finish.
package remoteagent

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// duplicateRetryMin/Max: a refused duplicate costs the gateway nothing, so
// the next attempt follows soon, with jitter. After duplicateBackoffAfter
// in a row — more replicas announced than this agent can reach, such as one
// that went away while DNS still lists it — the wait doubles up to
// duplicateRetryCeiling (or the retry ceiling, if higher), so thousands of
// agents do not keep the hub busy with handshakes. Its own bound: the retry
// ceiling is short so an agent is back soon after an outage, while this state
// lasts until DNS or the announced count changes. Variables only so tests can
// shorten them.
var (
	duplicateRetryMin     = time.Second
	duplicateRetryMax     = 3 * time.Second
	duplicateRetryCeiling = 30 * time.Second
)

const duplicateBackoffAfter = 5

// noRoomAttempts failed attempts during a handover make room by closing an
// old-certificate connection.
const noRoomAttempts = 3

// errAttemptTimedOut: a connection attempt got no answer within its bound —
// with no answer at all, the gateway's connection queue is the likely cause.
var errAttemptTimedOut = errors.New("the connection attempt got no answer in time")

// tunnelManager outlives the identities it serves.
type tunnelManager struct {
	cfg        agentconfig.AgentRuntimeConfig
	instanceID string
	// startedAt (Unix nanoseconds) orders this process's display name against
	// other processes of the agent during a rollout (TunnelHello).
	startedAt  int64
	apiAddress string
	logger     *logpkg.Logger
	events     *identityEvents
	now        func() time.Time
	// connect opens one connection and waits for its Welcome; dialAPI
	// connects to the Kubernetes API. Both injectable for tests.
	connect func(ctx context.Context, current identity, held []string) (*tunnelConnection, error)
	dialAPI func(ctx context.Context) (net.Conn, error)

	streams atomic.Int64 // tunneled connections of the process

	mu            sync.Mutex
	current       *identity
	conns         map[*tunnelConnection]struct{}
	lastAnnounced int
	stopping      bool
	noRoom        int // consecutive attempts that found no room, during a handover
	wake          chan struct{}

	duplicates int // consecutive duplicate refusals; run's own state, no lock
}

// newTunnelManager builds the tunnel side of one agent process. A refusal of
// the identity is only logged here: the lifecycle control channel, which
// presents the same certificate, decides on recovery — the tunnel must not
// mint and publish credentials on every refused attempt.
func newTunnelManager(cfg agentconfig.AgentRuntimeConfig, instanceID, apiAddress string, events *identityEvents, logger *logpkg.Logger) *tunnelManager {
	m := &tunnelManager{
		cfg: cfg, instanceID: instanceID, startedAt: time.Now().UnixNano(), apiAddress: apiAddress, logger: logger, events: events,
		now: time.Now, conns: map[*tunnelConnection]struct{}{}, lastAnnounced: 1, wake: make(chan struct{}, 1),
	}
	m.connect = m.openConnection
	m.dialAPI = func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", m.apiAddress)
	}
	return m
}

// adopt makes current the identity of new connections. A renewal keeps the
// connections under the older certificate until they are handed over; any
// other change (recovery, re-enrollment) closes them at once.
func (m *tunnelManager) adopt(current identity) {
	var closing []*tunnelConnection
	m.mu.Lock()
	if m.current != nil && m.current.sameCredential(current) {
		m.mu.Unlock()
		return
	}
	previous := m.current
	m.current = &current
	m.noRoom = 0
	if previous != nil && !sameTrustEpoch(*previous, current) {
		for conn := range m.conns {
			closing = append(closing, conn)
		}
	}
	m.mu.Unlock()
	for _, conn := range closing {
		conn.close(errIdentityReplaced)
	}
	m.signal()
}

var (
	errIdentityReplaced = errors.New("the agent identity was replaced")
	errHandedOver       = errors.New("handed over to a connection under a newer certificate")
	errReplacedByNew    = errors.New("replaced by a newer connection to the same replica")
	errNoRoom           = errors.New("closed to make room for a connection under the renewed certificate")
	errShutdown         = errors.New("the agent is shutting down")
)

func sameTrustEpoch(left, right identity) bool {
	return left.InstallationID == right.InstallationID && left.ClusterID == right.ClusterID &&
		left.IdentityRevision == right.IdentityRevision && left.LifecycleGeneration == right.LifecycleGeneration
}

func (m *tunnelManager) signal() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// run keeps the coverage until ctx ends (SIGTERM); drain then does the rest.
func (m *tunnelManager) run(ctx context.Context) {
	delay := m.cfg.RetryInitialDelay
	for {
		current, held, missing := m.plan()
		if current == nil || !missing {
			select {
			case <-ctx.Done():
				return
			case <-m.wake:
			}
			continue
		}
		conn, err := m.connect(ctx, *current, held)
		if ctx.Err() != nil {
			if conn != nil {
				conn.close(errShutdown)
			}
			return
		}
		if err == nil {
			m.install(conn)
			delay = m.cfg.RetryInitialDelay
			m.duplicates = 0
			continue
		}
		wait := m.afterFailure(err, &delay)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// plan reports the identity to connect with, the replicas it already covers,
// and whether more are needed.
func (m *tunnelManager) plan() (*identity, []string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.current == nil || m.stopping {
		return nil, nil, false
	}
	covered := m.coveredLocked()
	return m.current, covered, len(covered) < max(1, m.announcedLocked())
}

// coveredLocked lists the replicas held by a current, usable connection under
// the current certificate. CALLER HOLDS mu.
func (m *tunnelManager) coveredLocked() []string {
	seen := map[string]bool{}
	var covered []string
	for conn := range m.conns {
		if conn.usableLocked() && m.current != nil && conn.identity.sameCredential(*m.current) && !seen[conn.replicaID] {
			seen[conn.replicaID] = true
			covered = append(covered, conn.replicaID)
		}
	}
	return covered
}

// announcedLocked is the ready replica count: the largest any live
// connection's replica announced last, or the last one known. CALLER HOLDS mu.
func (m *tunnelManager) announcedLocked() int {
	announced := 0
	for conn := range m.conns {
		if !conn.shutdown && conn.ctx.Err() == nil {
			announced = max(announced, conn.announced)
		}
	}
	if announced == 0 {
		return m.lastAnnounced
	}
	m.lastAnnounced = announced
	return announced
}

// install records a welcomed connection: the one it supersedes on the same
// replica retires (renewal) or closes (same certificate, or another epoch).
func (m *tunnelManager) install(conn *tunnelConnection) {
	var retiring, closing []*tunnelConnection
	m.mu.Lock()
	if m.stopping {
		m.mu.Unlock()
		conn.close(errShutdown)
		return
	}
	if conn.ctx.Err() != nil {
		// It ended between Welcome and now, and remove already ran: keeping
		// it would retire its neighbors for nothing and never forget it.
		m.mu.Unlock()
		m.signal()
		return
	}
	m.noRoom = 0
	for other := range m.conns {
		if other.replicaID != conn.replicaID || other.retiring || other.shutdown {
			continue
		}
		switch {
		case !sameTrustEpoch(other.identity, conn.identity):
			closing = append(closing, other)
		case other.identity.sameCredential(conn.identity):
			// The gateway replaced it: the agent had lost it.
			closing = append(closing, other)
		default:
			other.retiring = true
			retiring = append(retiring, other)
		}
	}
	m.conns[conn] = struct{}{}
	announced := conn.announced
	m.mu.Unlock()
	for _, other := range closing {
		other.close(errReplacedByNew)
	}
	for _, other := range retiring {
		other.retire(agentv1.TunnelRetiringReason_TUNNEL_RETIRING_REASON_RENEWAL)
	}
	m.events.tunnelSupported()
	m.logger.TypedWithFields(logpkg.LogTypeSystem, map[string]any{
		"replica_id": conn.replicaID, "ready_replicas": announced,
	}).Info("Agent tunnel connected to gateway replica")
}

// afterFailure judges a failed attempt and returns the wait before the next.
func (m *tunnelManager) afterFailure(err error, delay *time.Duration) time.Duration {
	code := status.Code(err)
	fields := map[string]any{"grpc_status": grpcStatus(err), "reason": grpcReason(err)}
	if code == codes.AlreadyExists {
		// Landed on a replica it already holds.
		m.duplicates++
		return m.duplicateWait()
	}
	m.duplicates = 0
	switch {
	case code == codes.Unimplemented, tunnelwire.ReasonOf(err) == tunnelwire.ReasonProtocolUnsupported:
		m.events.tunnelUnsupported(context.Background())
	case identityRecoveryRequired(err):
		// The lifecycle control channel decides on recovery (newTunnelManager).
		m.logger.TypedWithFields(logpkg.LogTypeAuth, fields).Warn("Agent tunnel refused the agent identity")
	case errors.Is(err, errAttemptTimedOut) || code == codes.ResourceExhausted:
		m.makeRoomDuringHandover()
		m.logger.TypedWithFields(logpkg.LogTypeSystem, fields).Warn("Agent tunnel connection attempt failed")
	default:
		m.logger.TypedWithFields(logpkg.LogTypeSystem, fields).Warn("Agent tunnel connection attempt failed")
	}
	wait := jittered(*delay)
	*delay = nextRetryDelay(*delay, m.cfg.RetryMaxDelay)
	return wait
}

// duplicateWait is the wait after the latest of m.duplicates refusals in a
// row: one to three seconds, then doubling up to the duplicate ceiling.
func (m *tunnelManager) duplicateWait() time.Duration {
	ceiling := max(duplicateRetryCeiling, m.cfg.RetryMaxDelay, duplicateRetryMax)
	wait := duplicateRetryMin + time.Duration(rand.Int64N(int64(duplicateRetryMax-duplicateRetryMin)))
	for i := duplicateBackoffAfter; i < m.duplicates && wait < ceiling; i++ {
		wait *= 2
	}
	return min(wait, ceiling)
}

// makeRoomDuringHandover closes one connection under an older certificate
// after noRoomAttempts attempts found no room: its replica has no slot for
// the new connection while the old one holds it. Its streams end; a new
// connection follows at once.
func (m *tunnelManager) makeRoomDuringHandover() {
	m.mu.Lock()
	var victim *tunnelConnection
	for conn := range m.conns {
		if conn.retiring || conn.shutdown || conn.ctx.Err() != nil || m.current == nil || conn.identity.sameCredential(*m.current) {
			continue
		}
		if victim == nil || conn.connectedAt.Before(victim.connectedAt) {
			victim = conn
		}
	}
	if victim == nil {
		m.noRoom = 0
		m.mu.Unlock()
		return
	}
	m.noRoom++
	if m.noRoom < noRoomAttempts {
		m.mu.Unlock()
		return
	}
	m.noRoom = 0
	m.mu.Unlock()
	m.logger.TypedWithFields(logpkg.LogTypeSystem, map[string]any{"replica_id": victim.replicaID}).
		Warn("No room on the gateway for the renewed certificate's connection; closing the old connection to make room")
	victim.close(errNoRoom)
	m.signal()
}

// remove forgets a connection that ended.
func (m *tunnelManager) remove(conn *tunnelConnection) {
	m.mu.Lock()
	delete(m.conns, conn)
	m.mu.Unlock()
	m.signal()
}

// streamEnded closes a retiring connection that carries nothing any more.
func (m *tunnelManager) streamEnded(conn *tunnelConnection) {
	m.streams.Add(-1)
	if conn.streams.Add(-1) > 0 {
		return
	}
	m.mu.Lock()
	idle := conn.retiring || conn.shutdown
	m.mu.Unlock()
	if idle {
		conn.close(errHandedOver)
	}
}

// ready: current connections to all ready replicas but one (at least one).
func (m *tunnelManager) ready() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopping {
		return false
	}
	return len(m.coveredLocked()) >= max(1, m.announcedLocked()-1)
}

// drain announces the shutdown, refuses new dials and waits up to window
// for the open streams, then closes everything.
func (m *tunnelManager) drain(window time.Duration) {
	m.mu.Lock()
	m.stopping = true
	conns := make([]*tunnelConnection, 0, len(m.conns))
	for conn := range m.conns {
		conn.shutdown = true
		conns = append(conns, conn)
	}
	m.mu.Unlock()
	for _, conn := range conns {
		conn.retire(agentv1.TunnelRetiringReason_TUNNEL_RETIRING_REASON_SHUTDOWN)
	}
	if active := m.streams.Load(); active > 0 {
		m.logger.TypedWithFields(logpkg.LogTypeSystem, map[string]any{"streams": active, "window": window.String()}).
			Info("Agent tunnel draining: open streams may finish")
		deadline := time.Now().Add(window)
		for m.streams.Load() > 0 && time.Now().Before(deadline) {
			time.Sleep(100 * time.Millisecond)
		}
	}
	for _, conn := range conns {
		conn.close(errShutdown)
	}
}

// jittered spreads a retry delay by ±20%.
func jittered(delay time.Duration) time.Duration {
	spread := int64(delay) / 5
	if spread <= 0 {
		return delay
	}
	return delay - time.Duration(spread) + time.Duration(rand.Int64N(2*spread+1))
}
