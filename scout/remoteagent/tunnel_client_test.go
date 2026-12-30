// tunnel_client_test.go pins the agent tunnel manager's decisions without a
// gateway: it connects one attempt at a time until every announced replica is
// held, naming the held replicas; readiness is all ready replicas but one; the
// replica count is the largest announced; a renewal retires the old
// connection to a replica once the new one is welcomed there, and makes room
// after repeated unanswered attempts; a new trust epoch closes the old
// connections at once; an ended connection is never installed; duplicates
// back off; a refused identity does not recover; an older hub is reported
// once; one connection never reconnects to another replica; and an
// unanswered attempt is told apart.
package remoteagent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/agenttunnel/agenttunneltest"
	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

func testLogger(t *testing.T) *logpkg.Logger {
	t.Helper()
	logger, err := logpkg.New(&logpkg.Config{Level: logpkg.LogLevel("ERROR"), Format: "json", Output: "discard"})
	if err != nil {
		t.Fatal(err)
	}
	return logger
}

func testTunnelManager(t *testing.T) *tunnelManager {
	t.Helper()
	cfg := *agentconfig.DefaultAgentRuntimeConfig()
	cfg.RetryInitialDelay, cfg.RetryMaxDelay = 10*time.Millisecond, 20*time.Millisecond
	previousMin, previousMax, previousCeiling := duplicateRetryMin, duplicateRetryMax, duplicateRetryCeiling
	duplicateRetryMin, duplicateRetryMax = time.Millisecond, 2*time.Millisecond
	t.Cleanup(func() {
		duplicateRetryMin, duplicateRetryMax, duplicateRetryCeiling = previousMin, previousMax, previousCeiling
	})
	return newTunnelManager(cfg, "instance-1", "127.0.0.1:1", nil, testLogger(t))
}

// fakeConnection is a welcomed connection that never talks to a gateway.
func fakeConnection(t *testing.T, m *tunnelManager, current identity, replicaID string, announced int) *tunnelConnection {
	t.Helper()
	clientConn, err := grpc.NewClient("passthrough:///unused", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	return &tunnelConnection{
		m: m, identity: current, clientConn: clientConn, replicaID: replicaID, announced: announced,
		connectedAt: time.Now(), ctx: ctx, cancel: cancel, outbox: make(chan *agentv1.ControlRequest, 4),
	}
}

func testIdentity(certificate string, generation uint64) identity {
	return identity{
		InstallationID: "installation", ClusterID: "rc-1", IdentityRevision: 1, LifecycleGeneration: generation,
		CertificatePEM: []byte(certificate), CertificateExpires: time.Now().Add(time.Hour),
	}
}

func runManager(t *testing.T, m *tunnelManager) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

func connectionCount(m *tunnelManager) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.conns)
}

// Through a load balancer the agent lands on replicas at random; it keeps
// trying, one attempt at a time, until it holds every announced replica, and
// each attempt names what it holds.
func TestTunnelManager_ConnectsUntilEveryReplicaIsHeld(t *testing.T) {
	m := testTunnelManager(t)
	landings := []string{"r1", "r1", "r2", "r1", "r2", "r3"}
	var mu sync.Mutex
	var heldSeen [][]string
	var inFlight, overlapped atomic.Int32
	m.connect = func(_ context.Context, current identity, held []string) (*tunnelConnection, error) {
		if inFlight.Add(1) > 1 {
			overlapped.Store(1)
		}
		defer inFlight.Add(-1)
		mu.Lock()
		heldSeen = append(heldSeen, append([]string(nil), held...))
		landing := landings[0]
		if len(landings) > 1 {
			landings = landings[1:]
		}
		mu.Unlock()
		if slices.Contains(held, landing) {
			return nil, status.Error(codes.AlreadyExists, "duplicate")
		}
		return fakeConnection(t, m, current, landing, 3), nil
	}
	m.adopt(testIdentity("cert-1", 1))
	runManager(t, m)
	waitUntil(t, "three replicas held", func() bool { return connectionCount(m) == 3 })
	if overlapped.Load() != 0 {
		t.Fatal("two connection attempts ran at once")
	}
	mu.Lock()
	defer mu.Unlock()
	last := heldSeen[len(heldSeen)-1]
	slices.Sort(last)
	if !slices.Equal(last, []string{"r1", "r2"}) {
		t.Fatalf("the last attempt named %v as held", last)
	}
	if !m.ready() {
		t.Fatal("not ready while holding every replica")
	}
}

// Ready with all ready replicas but one; with one replica, with it.
func TestTunnelManager_ReadinessIsAllButOne(t *testing.T) {
	for _, tt := range []struct {
		replicas, held int
		ready          bool
	}{
		{1, 0, false}, {1, 1, true},
		{2, 0, false}, {2, 1, true},
		{3, 1, false}, {3, 2, true},
	} {
		m := testTunnelManager(t)
		current := testIdentity("cert-1", 1)
		m.adopt(current)
		announcer := fakeConnection(t, m, testIdentity("other", 1), "announcer", tt.replicas)
		announcer.retiring = true // counts for the replica count, not coverage
		m.conns[announcer] = struct{}{}
		for index := range tt.held {
			m.conns[fakeConnection(t, m, current, string(rune('a'+index)), tt.replicas)] = struct{}{}
		}
		if got := m.ready(); got != tt.ready {
			t.Errorf("%d replicas, %d held: ready = %v, want %v", tt.replicas, tt.held, got, tt.ready)
		}
	}
}

// The replica count is the largest one any live connection was told last; a
// replica still announcing the old count during a rollout does not lower it.
func TestTunnelManager_ReplicaCountIsTheLargestAnnounced(t *testing.T) {
	m := testTunnelManager(t)
	current := testIdentity("cert-1", 1)
	m.adopt(current)
	three := fakeConnection(t, m, current, "r1", 3)
	two := fakeConnection(t, m, current, "r2", 2)
	m.conns[three], m.conns[two] = struct{}{}, struct{}{}
	m.mu.Lock()
	if got := m.announcedLocked(); got != 3 {
		t.Fatalf("announced = %d, want 3", got)
	}
	m.mu.Unlock()
	three.close(errors.New("gone"))
	m.mu.Lock()
	defer m.mu.Unlock()
	if got := m.announcedLocked(); got != 2 {
		t.Fatalf("announced after the larger one left = %d, want 2", got)
	}
}

// A renewal: the old connection to a replica retires only once the new one
// is welcomed there, and is told so.
func TestTunnelManager_RenewalRetiresAfterWelcome(t *testing.T) {
	m := testTunnelManager(t)
	first := testIdentity("cert-1", 1)
	m.adopt(first)
	old := fakeConnection(t, m, first, "r1", 1)
	m.install(old)
	renewed := testIdentity("cert-2", 1)
	m.adopt(renewed)
	if old.retiring || old.ctx.Err() != nil {
		t.Fatal("adopting the renewal touched the old connection")
	}
	m.install(fakeConnection(t, m, renewed, "r1", 1))
	m.mu.Lock()
	retiring := old.retiring
	m.mu.Unlock()
	if !retiring {
		t.Fatal("the old connection did not retire after the new one was welcomed")
	}
	select {
	case message := <-old.outbox:
		if message.GetRetiring().GetReason() != agentv1.TunnelRetiringReason_TUNNEL_RETIRING_REASON_RENEWAL {
			t.Fatalf("told %v", message)
		}
	default:
		t.Fatal("the old connection was not told it retires")
	}
	waitUntil(t, "the empty retiring connection closed", func() bool { return old.ctx.Err() != nil })
}

// No room for the renewed certificate's connection: after a few attempts
// that got no answer the old connection to a replica gives its slot. The
// error is the one openConnection returns for an unanswered attempt
// (TestTunnelConnection_UnansweredAttemptIsTimedOut).
func TestTunnelManager_MakesRoomAfterRepeatedNoRoom(t *testing.T) {
	m := testTunnelManager(t)
	first := testIdentity("cert-1", 1)
	m.adopt(first)
	old := fakeConnection(t, m, first, "r1", 1)
	m.install(old)
	var attempts atomic.Int32
	m.connect = func(_ context.Context, current identity, _ []string) (*tunnelConnection, error) {
		if attempts.Add(1) <= noRoomAttempts {
			return nil, fmt.Errorf("open the agent tunnel: %w", fmt.Errorf("%w: %w", errAttemptTimedOut, context.DeadlineExceeded))
		}
		return fakeConnection(t, m, current, "r1", 1), nil
	}
	m.adopt(testIdentity("cert-2", 1))
	runManager(t, m)
	waitUntil(t, "the old connection closed for room", func() bool { return errors.Is(context.Cause(old.ctx), errNoRoom) })
	waitUntil(t, "the new connection", func() bool { return attempts.Load() > noRoomAttempts && connectionCount(m) == 1 })
}

// Another trust epoch (recovery) closes the old connections at once.
func TestTunnelManager_NewEpochClosesOldConnections(t *testing.T) {
	m := testTunnelManager(t)
	first := testIdentity("cert-1", 1)
	m.adopt(first)
	old := fakeConnection(t, m, first, "r1", 1)
	m.install(old)
	m.adopt(testIdentity("cert-2", 2))
	if !errors.Is(context.Cause(old.ctx), errIdentityReplaced) {
		t.Fatalf("old connection after recovery: %v", context.Cause(old.ctx))
	}
}

// A connection already ended by the time it is installed is dropped, not
// kept forever: it would retire its neighbors on the same replica.
func TestTunnelManager_InstallDropsAnEndedConnection(t *testing.T) {
	m := testTunnelManager(t)
	first := testIdentity("cert-1", 1)
	m.adopt(first)
	old := fakeConnection(t, m, first, "r1", 1)
	m.install(old)
	renewed := testIdentity("cert-2", 1)
	m.adopt(renewed)
	ended := fakeConnection(t, m, renewed, "r1", 1)
	ended.cancel(errors.New("control stream ended after welcome"))
	m.install(ended)
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, kept := m.conns[ended]; kept || old.retiring || len(m.conns) != 1 {
		t.Fatalf("ended connection kept=%v, old retiring=%v, %d connections", kept, old.retiring, len(m.conns))
	}
}

// Refused duplicates are retried within seconds, and slower after several in
// a row up to their own ceiling, above the shorter retry ceiling: more
// replicas announced than reachable must not keep the hub busy.
func TestTunnelManager_DuplicatesBackOff(t *testing.T) {
	m := testTunnelManager(t)
	m.cfg.RetryMaxDelay = 20 * time.Millisecond
	duplicateRetryMin, duplicateRetryMax = 10*time.Millisecond, 20*time.Millisecond
	duplicateRetryCeiling = 100 * time.Millisecond
	delay := m.cfg.RetryInitialDelay
	duplicate := status.Error(codes.AlreadyExists, "duplicate")
	var waits []time.Duration
	for range duplicateBackoffAfter + 4 {
		waits = append(waits, m.afterFailure(duplicate, &delay))
	}
	if waits[duplicateBackoffAfter-1] >= duplicateRetryMax {
		t.Fatalf("waits before the backoff: %v", waits)
	}
	if last := waits[len(waits)-1]; last != duplicateRetryCeiling {
		t.Fatalf("waits after the backoff: %v, want up to %s", waits, duplicateRetryCeiling)
	}
	m.afterFailure(status.Error(codes.Unavailable, "down"), &delay)
	if got := m.afterFailure(duplicate, &delay); got >= duplicateRetryMax {
		t.Fatalf("another failure did not reset the duplicate count: %v", got)
	}
}

// A refused identity is only logged: recovery is the lifecycle control
// channel's call, so a failing hub API cannot make the agent mint and publish
// a credential on every attempt.
func TestTunnelManager_RefusedIdentityDoesNotRecover(t *testing.T) {
	m := testTunnelManager(t)
	kube := fake.NewSimpleClientset()
	m.events = newIdentityEvents(kube, "vorp-agent", "agent-0", time.Now, time.Second, testLogger(t))
	delay := m.cfg.RetryInitialDelay
	for _, err := range []error{
		status.Error(codes.Unauthenticated, "agent identity is not current"),
		status.Error(codes.Unavailable, "agent tunnel admission failed"),
		status.Error(codes.Aborted, "a newer certificate of this agent instance is served"),
	} {
		if wait := m.afterFailure(err, &delay); wait <= 0 {
			t.Fatalf("%v: no wait before the next attempt", err)
		}
	}
	events, err := kube.CoreV1().Events("vorp-agent").List(context.Background(), metav1.ListOptions{})
	if err != nil || len(events.Items) != 0 {
		t.Fatalf("events = %v, %v", events, err)
	}
}

// An older hub, and a hub that does not speak this protocol version, are
// reported once, as an Event, until a gateway welcomes the agent.
func TestTunnelManager_OlderHubIsReportedOnce(t *testing.T) {
	m := testTunnelManager(t)
	kube := fake.NewSimpleClientset()
	m.events = newIdentityEvents(kube, "vorp-agent", "agent-0", time.Now, time.Second, testLogger(t))
	delay := m.cfg.RetryInitialDelay
	unsupported := status.Error(codes.Unimplemented, "unknown service")
	m.afterFailure(unsupported, &delay)
	m.afterFailure(tunnelwire.Error(codes.FailedPrecondition, tunnelwire.ReasonProtocolUnsupported, "version 2 is not supported"), &delay)
	events, err := kube.CoreV1().Events("vorp-agent").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(events.Items) != 1 || events.Items[0].Reason != eventReasonTunnelUnsupported {
		t.Fatalf("events = %v", events.Items)
	}
	m.events.tunnelSupported()
	m.afterFailure(unsupported, &delay)
	if events, _ = kube.CoreV1().Events("vorp-agent").List(context.Background(), metav1.ListOptions{}); len(events.Items) != 2 {
		t.Fatalf("after a welcome the next refusal was not reported again: %d events", len(events.Items))
	}
}

// One connection is one transport: gRPC must not reconnect it — through the
// load balancer that would be another replica.
func TestTunnelConnection_NeverReconnects(t *testing.T) {
	hub := agenttunneltest.NewHub(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var accepted atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = conn.Close() // a gateway that drops every connection
		}
	}()
	m := testTunnelManager(t)
	m.cfg.TunnelGatewayAddress = listener.Addr().String()
	m.cfg.TunnelServerName = agenttunneltest.ServerName
	m.cfg.TunnelCAFile = hub.CAFile
	m.cfg.RPCTimeout = 3 * time.Second
	cert := hub.IssueAgent(time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	if _, err := m.openConnection(context.Background(), agentIdentity(cert), nil); err == nil {
		t.Fatal("a dropped connection was welcomed")
	}
	// gRPC's first reconnect would come after about a second.
	time.Sleep(1500 * time.Millisecond)
	if got := accepted.Load(); got != 1 {
		t.Fatalf("%d TCP connections for one tunnel connection, want 1", got)
	}
}

// An attempt the gateway never answers — the TCP connection waits in a full
// queue — ends at the attempt bound as errAttemptTimedOut, which the manager
// reads as "no room"; gRPC itself reports only Canceled there.
func TestTunnelConnection_UnansweredAttemptIsTimedOut(t *testing.T) {
	hub := agenttunneltest.NewHub(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	held := make(chan net.Conn, 4)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			held <- conn // accepted, never answered
		}
	}()
	t.Cleanup(func() {
		for len(held) > 0 {
			_ = (<-held).Close()
		}
	})
	m := testTunnelManager(t)
	m.cfg.TunnelGatewayAddress = listener.Addr().String()
	m.cfg.TunnelServerName = agenttunneltest.ServerName
	m.cfg.TunnelCAFile = hub.CAFile
	m.cfg.RPCTimeout = 300 * time.Millisecond
	cert := hub.IssueAgent(time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	_, err = m.openConnection(context.Background(), agentIdentity(cert), nil)
	if !errors.Is(err, errAttemptTimedOut) {
		t.Fatalf("unanswered attempt: %v", err)
	}
}
