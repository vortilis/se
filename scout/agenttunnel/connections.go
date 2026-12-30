// connections.go is the replica's table of admitted agent connections, the
// dials waiting for an agent, and the joined stream pairs.
//
// CHOOSING A CONNECTION FOR A DIAL. Among the cluster's connections on this
// replica: a current one that is fit (it acknowledged its last dial in time)
// and carries the fewest streams; failing that, an outgoing one handed over at
// a certificate renewal; never one whose agent is shutting down. A connection
// at its stream budget is skipped, and the replica-wide budget is checked
// first: a dial beyond either is refused before it is sent.
//
// FITNESS. A connection that does not acknowledge a dial within the ack
// bound takes no new dials; its streams go on. A late acknowledgment makes
// it fit again; an unfit connection that carries nothing is closed after a
// minute (stall.go), and the agent reconnects.
package agenttunnel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
)

// agentConn is one admitted agent connection: one transport, one Control
// stream, one tunnel session of the coordinator.
type agentConn struct {
	transport   *transport
	clusterID   string
	instanceID  string
	session     *registry.AgentSession
	connectedAt time.Time
	// outbox feeds the Control stream's sender (admission.go); a full outbox
	// fails a dial at once instead of blocking it.
	outbox chan *agentv1.ControlResponse
	// replicasChanged wakes the sender to announce the current replica count;
	// a wake never queues more than one announcement, and none is lost.
	replicasChanged chan struct{}
	ctx             context.Context
	cancel          context.CancelCauseFunc

	// Guarded by the table's mutex.
	retiring   agentv1.TunnelRetiringReason
	unfitSince time.Time // zero: fit
	streams    int       // joined pairs and dials being opened
}

// outgoing: a newer connection of the instance took over (the agent said so,
// or this replica admitted one); it takes new dials only as a fallback.
func (c *agentConn) outgoingLocked() bool {
	return c.retiring == agentv1.TunnelRetiringReason_TUNNEL_RETIRING_REASON_RENEWAL || c.session.Outgoing()
}

func (c *agentConn) shuttingDownLocked() bool {
	return c.retiring == agentv1.TunnelRetiringReason_TUNNEL_RETIRING_REASON_SHUTDOWN
}

// send queues one message for the agent; false when the connection ended or
// its outbox is full.
func (c *agentConn) send(message *agentv1.ControlResponse) bool {
	if c.ctx.Err() != nil {
		return false
	}
	select {
	case c.outbox <- message:
		return true
	default:
		return false
	}
}

// pendingDial is a dial sent to an agent and not yet answered by a Data
// stream or a DialFailed.
type pendingDial struct {
	id      string
	conn    *agentConn
	acked   chan struct{}   // closed on the DialAck
	result  chan dialResult // one result, buffered
	ackOnce sync.Once
}

type dialResult struct {
	data   *agentData
	failed *agentv1.TunnelDialFailed
}

// agentData is the agent's Data stream for one dial. Its handler waits on
// done for the pair's verdict on the agent side.
type agentData struct {
	stream agentv1.AgentTunnelService_DataServer
	done   chan error
}

// connTable is safe for concurrent use.
type connTable struct {
	maxPerConn    int
	maxPerReplica int
	now           func() time.Time

	mu         sync.Mutex
	clusters   map[string]map[*agentConn]struct{}
	transports map[*transport]*agentConn
	dials      map[string]*pendingDial
	pairs      map[*pair]struct{}
	streams    int
	// idle is closed and replaced when streams drops to zero (drain).
	idle chan struct{}
}

func newConnTable(maxPerConn, maxPerReplica int, now func() time.Time) *connTable {
	return &connTable{
		maxPerConn: maxPerConn, maxPerReplica: maxPerReplica, now: now,
		clusters: map[string]map[*agentConn]struct{}{}, transports: map[*transport]*agentConn{},
		dials: map[string]*pendingDial{}, pairs: map[*pair]struct{}{}, idle: make(chan struct{}),
	}
}

var errTransportTaken = errors.New("the transport already carries an agent connection")

// add registers an admitted connection; one per transport.
func (t *connTable) add(conn *agentConn) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, taken := t.transports[conn.transport]; taken {
		return errTransportTaken
	}
	t.transports[conn.transport] = conn
	cluster := t.clusters[conn.clusterID]
	if cluster == nil {
		cluster = map[*agentConn]struct{}{}
		t.clusters[conn.clusterID] = cluster
	}
	cluster[conn] = struct{}{}
	return nil
}

// remove forgets the connection. Its dials and pairs end through the
// connection's context, which the caller cancelled: a waiting dial abandons
// itself (dial.go), so its pending entry is not removed here.
func (t *connTable) remove(conn *agentConn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.transports[conn.transport] == conn {
		delete(t.transports, conn.transport)
	}
	if cluster := t.clusters[conn.clusterID]; cluster != nil {
		delete(cluster, conn)
		if len(cluster) == 0 {
			delete(t.clusters, conn.clusterID)
		}
	}
}

// transportTaken reports whether the transport already carries an admitted
// connection.
func (t *connTable) transportTaken(tr *transport) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, taken := t.transports[tr]
	return taken
}

// reserve picks a connection for a dial of clusterID (see the file comment)
// and counts the dial against both budgets; with none, it says why.
func (t *connTable) reserve(clusterID string, exclude map[*agentConn]bool) (*agentConn, tunnelwire.Reason) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.streams >= t.maxPerReplica {
		return nil, tunnelwire.ReasonStreamLimit
	}
	var best *agentConn
	bestRank := 2
	atLimit, unfit := false, false
	for conn := range t.clusters[clusterID] {
		if exclude[conn] || conn.ctx.Err() != nil || conn.shuttingDownLocked() {
			continue
		}
		if !conn.unfitSince.IsZero() {
			unfit = true
			continue
		}
		if conn.streams >= t.maxPerConn {
			atLimit = true
			continue
		}
		rank := 0
		if conn.outgoingLocked() {
			rank = 1
		}
		if rank < bestRank || rank == bestRank && conn.streams < best.streams {
			best, bestRank = conn, rank
		}
	}
	switch {
	case best != nil:
		best.streams++
		t.streams++
		return best, ""
	case atLimit:
		return nil, tunnelwire.ReasonStreamLimit
	case unfit:
		return nil, tunnelwire.ReasonAgentTimeout
	default:
		return nil, tunnelwire.ReasonNoAgent
	}
}

// release gives back one reserved stream of conn.
func (t *connTable) release(conn *agentConn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	conn.streams--
	t.streams--
	if t.streams == 0 {
		close(t.idle)
		t.idle = make(chan struct{})
	}
}

// idleSignal is closed once no stream is reserved; check activeStreams first.
func (t *connTable) idleSignal() (int, <-chan struct{}) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.streams, t.idle
}

// addDial registers a dial about to be sent on conn.
func (t *connTable) addDial(conn *agentConn) (*pendingDial, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	dial := &pendingDial{id: hex.EncodeToString(raw[:]), conn: conn, acked: make(chan struct{}), result: make(chan dialResult, 1)}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.dials[dial.id] = dial
	return dial, nil
}

// abandon forgets a dial; false when its Data stream already claimed it (the
// result is then on its way).
func (t *connTable) abandon(dial *pendingDial) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.dials[dial.id] != dial {
		return false
	}
	delete(t.dials, dial.id)
	return true
}

var (
	errDialUnknown        = errors.New("the dial is not pending")
	errDialWrongTransport = errors.New("the dial was sent on another connection")
)

// claim hands the dial to the Data stream that answers it — only from the
// transport the dial was sent on.
func (t *connTable) claim(id string, tr *transport) (*pendingDial, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	dial := t.dials[id]
	if dial == nil {
		return nil, errDialUnknown
	}
	if dial.conn.transport != tr {
		return nil, errDialWrongTransport
	}
	delete(t.dials, id)
	return dial, nil
}

// failDial delivers the agent's DialFailed; false for an unknown dial or one
// sent on another connection.
func (t *connTable) failDial(conn *agentConn, failed *agentv1.TunnelDialFailed) bool {
	t.mu.Lock()
	dial := t.dials[failed.GetDialId()]
	if dial == nil || dial.conn != conn {
		t.mu.Unlock()
		return false
	}
	delete(t.dials, failed.GetDialId())
	t.mu.Unlock()
	dial.result <- dialResult{failed: failed}
	return true
}

// acknowledge records the agent's DialAck: the dial was received, and the
// connection is fit (again). It reports whether the connection was unfit.
func (t *connTable) acknowledge(conn *agentConn, id string) (recovered bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if dial := t.dials[id]; dial != nil && dial.conn == conn {
		dial.ackOnce.Do(func() { close(dial.acked) })
	}
	recovered = !conn.unfitSince.IsZero()
	conn.unfitSince = time.Time{}
	return recovered
}

// markUnfit takes conn out of the dial rotation; false when it already was.
func (t *connTable) markUnfit(conn *agentConn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !conn.unfitSince.IsZero() {
		return false
	}
	conn.unfitSince = t.now()
	return true
}

func (t *connTable) setRetiring(conn *agentConn, reason agentv1.TunnelRetiringReason) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if reason == agentv1.TunnelRetiringReason_TUNNEL_RETIRING_REASON_SHUTDOWN || conn.retiring == agentv1.TunnelRetiringReason_TUNNEL_RETIRING_REASON_UNSPECIFIED {
		conn.retiring = reason
	}
}

// connections is a snapshot of every admitted connection.
func (t *connTable) connections() []*agentConn {
	t.mu.Lock()
	defer t.mu.Unlock()
	conns := make([]*agentConn, 0, len(t.transports))
	for _, conn := range t.transports {
		conns = append(conns, conn)
	}
	return conns
}

func (t *connTable) addPair(p *pair) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pairs[p] = struct{}{}
}

// pairSnapshot is a copy of the joined pairs, for the stall sweep.
func (t *connTable) pairSnapshot() []*pair {
	t.mu.Lock()
	defer t.mu.Unlock()
	pairs := make([]*pair, 0, len(t.pairs))
	for p := range t.pairs {
		pairs = append(pairs, p)
	}
	return pairs
}

// unfitSnapshot lists the unfit connections: since when, and their streams.
type unfitConn struct {
	conn    *agentConn
	since   time.Time
	streams int
}

func (t *connTable) unfitSnapshot() []unfitConn {
	t.mu.Lock()
	defer t.mu.Unlock()
	var unfit []unfitConn
	for _, conn := range t.transports {
		if !conn.unfitSince.IsZero() {
			unfit = append(unfit, unfitConn{conn: conn, since: conn.unfitSince, streams: conn.streams})
		}
	}
	return unfit
}
