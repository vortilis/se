// tunnel_test.go pins the gateway side of the agent tunnel end to end over
// real TLS on loopback: admission (Welcome, duplicates, handover, the agent's
// reported name), dials
// joined both ways with half-close in each direction, a slow reader holding
// only its own stream, Data bound to the transport and dial it answers,
// budgets refused before the dial is sent, fitness by DialAck, the stall
// sweep, drain, and old agents refused quietly.
package agenttunnel_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/status"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/agenttunnel"
	"vortilis.com/vorpilot/internal/enterprise/agenttunnel/agenttunneltest"
	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
)

func waitFor(t *testing.T, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

type dialOutcome struct {
	stream dialStream
	err    error
}

// dialAsync starts a Scout dial; its result arrives once the agent answered.
func (h *harness) dialAsync(timeout time.Duration) <-chan dialOutcome {
	result := make(chan dialOutcome, 1)
	go func() {
		stream, err := h.scoutDial(context.Background(), timeout)
		result <- dialOutcome{stream: stream, err: err}
	}()
	return result
}

func awaitDial(t *testing.T, result <-chan dialOutcome) dialOutcome {
	t.Helper()
	select {
	case outcome := <-result:
		return outcome
	case <-time.After(10 * time.Second):
		t.Fatal("the dial did not end")
	}
	return dialOutcome{}
}

// open runs one dial through agent to an opened pair.
func (h *harness) open(agent *scriptedAgent) (dialStream, agentv1.AgentTunnelService_DataClient) {
	h.t.Helper()
	result := h.dialAsync(3 * time.Second)
	dial := agent.nextDial()
	agent.ack(dial)
	data := agent.openData(dial.GetDialId())
	outcome := awaitDial(h.t, result)
	if outcome.err != nil {
		h.t.Fatalf("dial = %v", outcome.err)
	}
	return outcome.stream, data
}

func sendData(t *testing.T, stream agentv1.AgentTunnelService_DataClient, payload []byte) {
	t.Helper()
	if err := stream.Send(&agentv1.DataRequest{Chunk: &agentv1.DataRequest_Data{Data: payload}}); err != nil {
		t.Fatal(err)
	}
}

func closeWriteData(t *testing.T, stream agentv1.AgentTunnelService_DataClient) {
	t.Helper()
	if err := stream.Send(&agentv1.DataRequest{Chunk: &agentv1.DataRequest_CloseWrite{CloseWrite: true}}); err != nil {
		t.Fatal(err)
	}
}

// flood writes far more than the windows on both hops; it blocks once they
// are full.
func flood(stream agentv1.AgentTunnelService_DataClient) {
	chunk := bytes.Repeat([]byte("x"), tunnelwire.MaxChunkBytes)
	for range 4 * (tunnelwire.ConnectionWindow / tunnelwire.MaxChunkBytes) {
		if stream.Send(&agentv1.DataRequest{Chunk: &agentv1.DataRequest_Data{Data: chunk}}) != nil {
			return
		}
	}
}

func (h *harness) newAgentCert() agenttunneltest.Issued {
	return h.IssueAgent(time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
}

func TestTunnel_WelcomeNamesTheReplicaAndItsBudget(t *testing.T) {
	h := newHarness(t)
	agent, err := h.dialAgent(h.agentCert, "instance-1")
	if err != nil {
		t.Fatal(err)
	}
	welcome := agent.welcome
	if welcome.GetReplicaId() != agenttunnel.ReplicaID() || welcome.GetReadyReplicas() != 1 ||
		welcome.GetProtocolVersion() != tunnelwire.ProtocolVersion || welcome.GetMaxStreamsPerConnection() != 512 {
		t.Fatalf("welcome = %v", welcome)
	}
	waitFor(t, "the live record", func() bool { return h.Live.HasCluster(agenttunneltest.ClusterID) })
	waitFor(t, "the upgrade mark cleared", func() bool {
		count, last := h.Store.MarkCount()
		return count == 1 && !last
	})
	agent.close()
	waitFor(t, "the live record released", func() bool { return !h.Live.HasCluster(agenttunneltest.ClusterID) })
}

func TestTunnel_HelloDisplayNameRecordedOnlyWhenItIsNews(t *testing.T) {
	h := newHarness(t)
	h.Store.SetAgentDisplayNameRecorded("prod-east", 200)
	connect := func(name string, started int64) {
		t.Helper()
		before, _ := h.Store.MarkCount()
		agent, err := h.dialAgentHello(h.agentCert, &agentv1.TunnelHello{
			InstanceId: "instance-1", ProtocolVersion: tunnelwire.ProtocolVersion, DisplayName: name, StartedAtUnixNano: started,
		})
		if err != nil {
			t.Fatal(err)
		}
		// The mark write follows admission, like the name's: once it is seen,
		// the admission decided about the name too.
		waitFor(t, "this admission", func() bool { count, _ := h.Store.MarkCount(); return count > before })
		agent.close()
		waitFor(t, "the live record released", func() bool { return !h.Live.HasCluster(agenttunneltest.ClusterID) })
	}
	// The recorded process, an older one, and no name at all cost no write.
	connect("prod-east", 200)
	connect("prod-east", 100)
	connect("", 300)
	if names := h.Store.DisplayNames(); len(names) != 0 {
		t.Fatalf("display name writes = %v, want none", names)
	}
	// Another name, or the same name from a newer process, is recorded (the
	// store decides about older processes with another name).
	connect("prod-west", 100)
	connect("prod-east", 300)
	waitFor(t, "the reports recorded", func() bool {
		names := h.Store.DisplayNames()
		slices.Sort(names) // two admissions' writes run on their own goroutines
		return slices.Equal(names, []string{"prod-east", "prod-west"})
	})
}

func TestTunnel_DialJoinsBothWaysWithHalfClose(t *testing.T) {
	h := newHarness(t)
	agent, err := h.dialAgent(h.agentCert, "instance-1")
	if err != nil {
		t.Fatal(err)
	}
	scout, data := h.open(agent)
	// Scout half-closes first; the agent still answers on the same stream.
	if err := scout.send([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := scout.closeWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := readFrames(dataRecv(data))
	if err != nil || string(got) != "request" {
		t.Fatalf("agent read %q, %v", got, err)
	}
	sendData(t, data, []byte("answer"))
	closeWriteData(t, data)
	answer, err := readFrames(scout.recv)
	if err != nil || string(answer) != "answer" {
		t.Fatalf("scout read %q, %v", answer, err)
	}
	// Both sides closed: the gateway ends both streams OK.
	if _, _, err := scout.recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("scout stream end = %v, want OK", err)
	}
	if _, err := data.Recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("agent stream end = %v, want OK", err)
	}
}

// An agent that ends its sending side the gRPC way (CloseSend) is a
// close_write for Scout, and Scout may still write.
func TestTunnel_AgentEOFIsCloseWrite(t *testing.T) {
	h := newHarness(t)
	agent, err := h.dialAgent(h.agentCert, "instance-1")
	if err != nil {
		t.Fatal(err)
	}
	scout, data := h.open(agent)
	sendData(t, data, []byte("all of it"))
	if err := data.CloseSend(); err != nil {
		t.Fatal(err)
	}
	if got, err := readFrames(scout.recv); err != nil || string(got) != "all of it" {
		t.Fatalf("scout read %q, %v", got, err)
	}
	if err := scout.send([]byte("late")); err != nil {
		t.Fatal(err)
	}
	if err := scout.closeWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := readFrames(dataRecv(data)); err != nil || string(got) != "late" {
		t.Fatalf("agent read after its EOF %q, %v", got, err)
	}
	if _, _, err := scout.recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("scout stream end = %v, want OK", err)
	}
}

// A reader that takes nothing holds only its own stream: the other stream on
// the same agent connection keeps flowing.
func TestTunnel_SlowReaderHoldsOnlyItsStream(t *testing.T) {
	h := newHarness(t)
	agent, err := h.dialAgent(h.agentCert, "instance-1")
	if err != nil {
		t.Fatal(err)
	}
	_, stalledData := h.open(agent) // its Scout side never reads
	blocked := make(chan struct{})
	go func() {
		flood(stalledData)
		close(blocked)
	}()
	waitFor(t, "the stalled stream to block at the gateway", func() bool { return h.Gateway.BlockedPairs() == 1 })
	scout, data := h.open(agent)
	if err := scout.send([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if err := scout.closeWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := readFrames(dataRecv(data)); err != nil || string(got) != "ping" {
		t.Fatalf("agent read %q, %v", got, err)
	}
	sendData(t, data, []byte("pong"))
	closeWriteData(t, data)
	if got, err := readFrames(scout.recv); err != nil || string(got) != "pong" {
		t.Fatalf("scout read %q, %v", got, err)
	}
	select {
	case <-blocked:
		t.Fatal("the stalled sender was not held back by flow control")
	default:
	}
	if h.Gateway.BlockedPairs() != 1 {
		t.Fatal("the stalled stream stopped being blocked")
	}
}

// A Data stream is accepted only for a pending dial, and only on the
// transport that dial went out on.
func TestTunnel_DataIsBoundToItsTransportAndDial(t *testing.T) {
	h := newHarness(t)
	agent, err := h.dialAgent(h.agentCert, "instance-1")
	if err != nil {
		t.Fatal(err)
	}
	other, err := h.dialAgent(h.newAgentCert(), "instance-2")
	if err != nil {
		t.Fatal(err)
	}
	result := h.dialAsync(3 * time.Second)
	dial := agent.nextDial()
	agent.ack(dial)
	if _, err := other.openData(dial.GetDialId()).Recv(); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("Data on another transport = %v", err)
	}
	if _, err := agent.openData("0123456789abcdef0123456789abcdef").Recv(); status.Code(err) != codes.NotFound {
		t.Fatalf("Data for an unknown dial = %v", err)
	}
	agent.openData(dial.GetDialId())
	if outcome := awaitDial(t, result); outcome.err != nil {
		t.Fatalf("the right Data stream did not open the dial: %v", outcome.err)
	}
}

// The end of an agent connection ends its streams.
func TestTunnel_ConnectionEndEndsItsStreams(t *testing.T) {
	h := newHarness(t)
	agent, err := h.dialAgent(h.agentCert, "instance-1")
	if err != nil {
		t.Fatal(err)
	}
	scout, _ := h.open(agent)
	agent.close()
	if _, err := readFrames(scout.recv); status.Code(err) != codes.Unavailable {
		t.Fatalf("scout stream after the agent left = %v", err)
	}
}

func TestTunnel_NoAgentIsRefused(t *testing.T) {
	h := newHarness(t)
	_, err := h.scoutDial(context.Background(), time.Second)
	if tunnelwire.ReasonOf(err) != tunnelwire.ReasonNoAgent || status.Code(err) != codes.Unavailable {
		t.Fatalf("dial without an agent = %v", err)
	}
}

// Budgets are checked before a dial is sent: the agent never sees it.
func TestTunnel_StreamBudgetRefusesBeforeSending(t *testing.T) {
	h := newHarness(t, func(gateway *agentconfig.GatewayConfig, _ *agentconfig.AgentEnrollmentConfig) {
		gateway.Tunnel.MaxStreamsPerAgentConnection = 1
		gateway.Tunnel.MaxStreamsPerReplica = 1
	})
	agent, err := h.dialAgent(h.agentCert, "instance-1")
	if err != nil {
		t.Fatal(err)
	}
	h.open(agent)
	if _, err := h.scoutDial(context.Background(), time.Second); tunnelwire.ReasonOf(err) != tunnelwire.ReasonStreamLimit || status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("dial beyond the budget = %v", err)
	}
	received := make(chan *agentv1.ControlResponse, 1)
	go func() {
		if message, err := agent.control.Recv(); err == nil {
			received <- message
		}
	}()
	select {
	case message := <-received:
		t.Fatalf("the agent got %v for a refused dial", message)
	case <-time.After(100 * time.Millisecond):
	}
}

// A connection that misses the ack is unfit: no new dials go to it while its
// streams go on, and a late ack makes it fit again.
func TestTunnel_DialAckDecidesFitness(t *testing.T) {
	h := newHarness(t)
	agent, err := h.dialAgent(h.agentCert, "instance-1")
	if err != nil {
		t.Fatal(err)
	}
	scout, data := h.open(agent)
	result := h.dialAsync(3 * time.Second)
	missed := agent.nextDial() // never acknowledged in time
	if outcome := awaitDial(t, result); tunnelwire.ReasonOf(outcome.err) != tunnelwire.ReasonAgentTimeout {
		t.Fatalf("unacknowledged dial = %v", outcome.err)
	}
	if counters := h.Gateway.ClusterCounters(); len(counters) != 1 || counters[0].UnfitConnections != 1 {
		t.Fatalf("census counters = %+v", counters)
	}
	if _, err := h.scoutDial(context.Background(), time.Second); tunnelwire.ReasonOf(err) != tunnelwire.ReasonAgentTimeout {
		t.Fatalf("dial while the only connection is unfit = %v", err)
	}
	// The open stream is untouched.
	sendData(t, data, []byte("still"))
	closeWriteData(t, data)
	if got, err := readFrames(scout.recv); err != nil || string(got) != "still" {
		t.Fatalf("the unfit connection's stream = %q, %v", got, err)
	}
	agent.ack(missed) // late
	waitFor(t, "fitness restored", func() bool { return len(h.Gateway.ClusterCounters()) == 0 })
	h.open(agent)
}

func TestTunnel_UnfitEmptyConnectionIsClosedBySweep(t *testing.T) {
	h := newHarness(t)
	agent, err := h.dialAgent(h.agentCert, "instance-1")
	if err != nil {
		t.Fatal(err)
	}
	result := h.dialAsync(3 * time.Second)
	agent.nextDial()
	awaitDial(t, result)
	h.Gateway.SweepAt(time.Now().Add(agenttunnel.UnfitCloseAfter / 2))
	if h.Gateway.Connections() != 1 {
		t.Fatal("an unfit connection was closed before its minute")
	}
	h.Gateway.SweepAt(time.Now().Add(agenttunnel.UnfitCloseAfter + time.Second))
	if _, err := agent.control.Recv(); status.Code(err) != codes.Unavailable {
		t.Fatalf("control stream of the closed unfit connection = %v", err)
	}
}

// The same certificate again, while the agent says it holds this replica, is
// refused before any API read; without the claim the old connection was
// lost and is replaced.
func TestTunnel_DuplicateAndReplacement(t *testing.T) {
	h := newHarness(t)
	first, err := h.dialAgent(h.agentCert, "instance-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.dialAgent(h.agentCert, "instance-1", agenttunnel.ReplicaID()); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("duplicate = %v", err)
	}
	if _, err := h.dialAgent(h.agentCert, "instance-1"); err != nil {
		t.Fatalf("replacement = %v", err)
	}
	if _, err := first.control.Recv(); status.Code(err) != codes.Aborted {
		t.Fatalf("replaced connection's control stream = %v", err)
	}
}

// A renewed certificate's connection takes over: dials go to it, the old one
// keeps its streams; the outgoing one is the fallback, and a connection
// whose agent is shutting down takes no dial at all.
func TestTunnel_HandoverAndShutdownRouting(t *testing.T) {
	h := newHarness(t)
	old, err := h.dialAgent(h.agentCert, "instance-1")
	if err != nil {
		t.Fatal(err)
	}
	oldScout, oldData := h.open(old)
	renewed, err := h.dialAgent(h.IssueAgent(time.Now(), time.Now().Add(2*time.Hour)), "instance-1")
	if err != nil {
		t.Fatal(err)
	}
	h.open(renewed) // the new dial goes to the renewed connection
	sendData(t, oldData, []byte("old stream lives"))
	closeWriteData(t, oldData)
	if got, err := readFrames(oldScout.recv); err != nil || string(got) != "old stream lives" {
		t.Fatalf("outgoing connection's stream = %q, %v", got, err)
	}
	renewed.retire(agentv1.TunnelRetiringReason_TUNNEL_RETIRING_REASON_SHUTDOWN)
	waitFor(t, "the shutdown notice", func() bool { return h.Gateway.ShuttingDown() == 1 })
	h.open(old) // the outgoing connection is the fallback
	old.retire(agentv1.TunnelRetiringReason_TUNNEL_RETIRING_REASON_SHUTDOWN)
	waitFor(t, "both shutting down", func() bool { return h.Gateway.ShuttingDown() == 2 })
	if _, err := h.scoutDial(context.Background(), time.Second); tunnelwire.ReasonOf(err) != tunnelwire.ReasonNoAgent {
		t.Fatalf("dial with only stopping agents = %v", err)
	}
}

// A write blocked for the stall bound closes that stream only, with
// STALLED_READER; shorter stalls are only counted.
func TestTunnel_StallSweep(t *testing.T) {
	h := newHarness(t)
	agent, err := h.dialAgent(h.agentCert, "instance-1")
	if err != nil {
		t.Fatal(err)
	}
	_, stalledData := h.open(agent)
	healthyScout, healthyData := h.open(agent)
	go flood(stalledData)
	waitFor(t, "a blocked write", func() bool { return h.Gateway.BlockedPairs() == 1 })
	later := time.Now().Add(2 * time.Minute)
	if counters := h.Gateway.ClusterCountersAt(later); len(counters) != 1 || counters[0].StalledStreams != 1 || counters[0].OldestStall < time.Minute {
		t.Fatalf("stall counters = %+v", counters)
	}
	h.Gateway.SweepAt(later)
	if h.Gateway.Pairs() != 2 {
		t.Fatal("a stall shorter than the bound closed a stream")
	}
	// A sweep that lands between two writes of the flood sees no blocked
	// write; the next one does, as the periodic sweep would.
	waitFor(t, "the stalled stream closed", func() bool {
		h.Gateway.SweepAt(time.Now().Add(h.Gateway.StalledReaderTimeout() + time.Minute))
		return h.Gateway.Pairs() == 1
	})
	for {
		if _, err := stalledData.Recv(); err != nil {
			if tunnelwire.ReasonOf(err) != tunnelwire.ReasonStalledReader {
				t.Fatalf("stalled stream end = %v", err)
			}
			break
		}
	}
	sendData(t, healthyData, []byte("fine"))
	closeWriteData(t, healthyData)
	if got, err := readFrames(healthyScout.recv); err != nil || string(got) != "fine" {
		t.Fatalf("the other stream = %q, %v", got, err)
	}
}

// Draining: no new agent connections or dials, every agent told, the window
// ends early once nothing is left.
func TestTunnel_Drain(t *testing.T) {
	h := newHarness(t)
	agent, err := h.dialAgent(h.agentCert, "instance-1")
	if err != nil {
		t.Fatal(err)
	}
	scout, data := h.open(agent)
	h.Gateway.BeginDrain()
	for {
		message, err := agent.control.Recv()
		if err != nil {
			t.Fatal(err)
		}
		if message.GetDraining() != nil {
			break
		}
	}
	if _, err := h.dialAgent(h.newAgentCert(), "instance-2"); status.Code(err) != codes.Unavailable {
		t.Fatalf("new agent connection while draining = %v", err)
	}
	if _, err := h.scoutDial(context.Background(), time.Second); tunnelwire.ReasonOf(err) != tunnelwire.ReasonGatewayDraining {
		t.Fatalf("dial while draining = %v", err)
	}
	drained := make(chan struct{})
	go func() {
		h.Gateway.WaitDrained(context.Background())
		close(drained)
	}()
	select {
	case <-drained:
		t.Fatal("the window ended with a stream still open")
	case <-time.After(50 * time.Millisecond):
	}
	_ = scout.closeWrite()
	closeWriteData(t, data)
	select {
	case <-drained:
	case <-time.After(5 * time.Second):
		t.Fatal("the window did not end once the streams were gone")
	}
}

func TestTunnel_ReplicaCountIsAnnounced(t *testing.T) {
	h := newHarness(t)
	agent, err := h.dialAgent(h.agentCert, "instance-1")
	if err != nil {
		t.Fatal(err)
	}
	h.Gateway.AnnounceReplicas(3)
	for {
		message, err := agent.control.Recv()
		if err != nil {
			t.Fatal(err)
		}
		if set := message.GetReplicaSet(); set != nil {
			if set.GetReadyReplicas() != 3 {
				t.Fatalf("announced %d", set.GetReadyReplicas())
			}
			return
		}
	}
}

// The agent's DialFailed: its API unreachable ends the dial with the agent's
// own reason; its stream budget spent moves the dial to another connection;
// its shutdown takes the connection out of the rotation (NO_AGENT).
func TestTunnel_DialFailedAnswers(t *testing.T) {
	h := newHarness(t)
	agent, err := h.dialAgent(h.agentCert, "instance-1")
	if err != nil {
		t.Fatal(err)
	}
	result := h.dialAsync(3 * time.Second)
	dial := agent.nextDial()
	agent.ack(dial)
	agent.fail(dial, agentv1.TunnelDialFailureReason_TUNNEL_DIAL_FAILURE_REASON_API_UNREACHABLE)
	outcome := awaitDial(t, result)
	why := ""
	for _, detail := range status.Convert(outcome.err).Details() {
		if info, ok := detail.(*errdetails.ErrorInfo); ok {
			why = info.GetMetadata()[tunnelwire.AgentFailureMetadataKey]
		}
	}
	if tunnelwire.ReasonOf(outcome.err) != tunnelwire.ReasonAgentDialFailed || status.Code(outcome.err) != codes.Unavailable ||
		why != agentv1.TunnelDialFailureReason_TUNNEL_DIAL_FAILURE_REASON_API_UNREACHABLE.String() {
		t.Fatalf("API unreachable = %v (%q)", outcome.err, why)
	}

	result = h.dialAsync(3 * time.Second)
	dial = agent.nextDial()
	agent.ack(dial)
	agent.fail(dial, agentv1.TunnelDialFailureReason_TUNNEL_DIAL_FAILURE_REASON_SHUTTING_DOWN)
	if outcome := awaitDial(t, result); tunnelwire.ReasonOf(outcome.err) != tunnelwire.ReasonNoAgent {
		t.Fatalf("agent shutting down = %v", outcome.err)
	}
	if h.Gateway.ShuttingDown() != 1 {
		t.Fatal("the connection of an agent shutting down was not taken out of the rotation")
	}
}

func TestTunnel_AgentStreamLimitMovesToAnotherConnection(t *testing.T) {
	h := newHarness(t)
	type received struct {
		agent *scriptedAgent
		dial  *agentv1.TunnelDial
	}
	dials := make(chan received, 4)
	for _, instance := range []string{"instance-1", "instance-2"} {
		agent, err := h.dialAgent(h.agentCert, instance)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				message, err := agent.control.Recv()
				if err != nil {
					return
				}
				if dial := message.GetDial(); dial != nil {
					dials <- received{agent: agent, dial: dial}
				}
			}
		}()
	}
	result := h.dialAsync(3 * time.Second)
	first := <-dials
	first.agent.ack(first.dial)
	first.agent.fail(first.dial, agentv1.TunnelDialFailureReason_TUNNEL_DIAL_FAILURE_REASON_STREAM_LIMIT)
	second := <-dials
	if second.agent == first.agent {
		t.Fatal("the dial went back to the connection that is out of budget")
	}
	second.agent.ack(second.dial)
	data := second.agent.openData(second.dial.GetDialId())
	if outcome := awaitDial(t, result); outcome.err != nil {
		t.Fatalf("dial through the other connection = %v", outcome.err)
	}
	closeWriteData(t, data)
}

// Only a certificate the registry refuses is Unauthenticated: a failing API
// is Unavailable, so the agent retries instead of recovering, and a protocol
// version the replica does not speak carries its own reason.
func TestTunnel_AdmissionRefusalsSayWhy(t *testing.T) {
	h := newHarness(t)
	h.Store.SetAuth(0, errors.New("the API is down"))
	if _, err := h.dialAgent(h.agentCert, "instance-1"); status.Code(err) != codes.Unavailable {
		t.Fatalf("admission while the API fails = %v", err)
	}
	h.Store.SetAuth(0, nil)
	stranger := h.AgentCA.Issue("spiffe://vortilis.com/agent/"+agenttunneltest.ClusterID, agenttunneltest.RouteHost,
		time.Now().Add(-time.Minute), time.Now().Add(time.Hour), x509.ExtKeyUsageClientAuth)
	if _, err := h.dialAgent(stranger, "instance-1"); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("a certificate the registry does not know = %v", err)
	}
	_, err := h.dialAgentHello(h.agentCert, &agentv1.TunnelHello{InstanceId: "instance-1", ProtocolVersion: tunnelwire.ProtocolVersion + 1})
	if status.Code(err) != codes.FailedPrecondition || tunnelwire.ReasonOf(err) != tunnelwire.ReasonProtocolUnsupported {
		t.Fatalf("another protocol version = %v", err)
	}
}

// A refused agent does not keep its connection: the certificate of a revoked one
// passes TLS until it expires, and its connections would take every slot.
func TestTunnel_RefusedConnectionIsClosed(t *testing.T) {
	h := newHarness(t)
	h.Store.SetAuth(0, errors.New("refused"))
	agent, err := h.dialAgent(h.agentCert, "instance-1")
	if err == nil {
		t.Fatal("the agent was admitted")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if !agent.conn.WaitForStateChange(ctx, connectivity.Ready) {
		t.Fatal("the refused agent still holds its connection")
	}
}

// The hello bound covers only Hello: a slow admission after it is bounded by
// the connect timeout instead, so a reconnect storm on a slow API is not cut
// at ten seconds.
func TestTunnel_AdmissionHasItsOwnBound(t *testing.T) {
	h := newHarness(t, func(gateway *agentconfig.GatewayConfig, _ *agentconfig.AgentEnrollmentConfig) {
		gateway.Tunnel.HelloTimeout = time.Second
		gateway.Tunnel.ConnectTimeout = 3 * time.Second
		gateway.Tunnel.DialAckTimeout = time.Second
	})
	// Authentication and its recheck: 1.6 s in all, past the hello bound.
	h.Store.SetAuth(800*time.Millisecond, nil)
	if _, err := h.dialAgent(h.agentCert, "instance-1"); err != nil {
		t.Fatalf("admission slower than the hello bound = %v", err)
	}
	h.Store.SetAuth(10*time.Second, nil)
	started := time.Now()
	if _, err := h.dialAgent(h.agentCert, "instance-2"); status.Code(err) != codes.Unavailable {
		t.Fatalf("admission slower than the connect timeout = %v", err)
	}
	if elapsed := time.Since(started); elapsed > 6*time.Second {
		t.Fatalf("the admission bound took %s", elapsed)
	}
}

// Agents older than the protocol dial the method of an earlier one until
// upgraded: they get Unimplemented.
func TestTunnel_OldAgentGetsUnimplemented(t *testing.T) {
	h := newHarness(t)
	conn, err := grpc.NewClient(h.AgentAddr, grpc.WithTransportCredentials(h.clientTLS(h.agentCert)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	stream, err := conn.NewStream(context.Background(), &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, "/AgentService/Connect")
	if err == nil {
		err = stream.RecvMsg(new(agentv1.ControlResponse))
	}
	if status.Code(err) != codes.Unimplemented {
		t.Fatalf("old agent method = %v", err)
	}
}

// A connection that never opens its control stream gives its slot back
// after the hello bound.
func TestTunnel_ConnectionWithoutHelloIsClosed(t *testing.T) {
	h := newHarness(t, func(gateway *agentconfig.GatewayConfig, _ *agentconfig.AgentEnrollmentConfig) {
		gateway.Tunnel.HelloTimeout = time.Second
	})
	certificate, err := tls.X509KeyPair(h.agentCert.CertPEM, h.agentCert.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(h.GatewayCA.Cert)
	conn, err := tls.Dial("tcp", h.AgentAddr, &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: agenttunneltest.ServerName, Certificates: []tls.Certificate{certificate},
		NextProtos: []string{"h2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	started := time.Now()
	buffer := make([]byte, 1024)
	for {
		if _, err := conn.Read(buffer); err != nil {
			var timeout net.Error
			if errors.As(err, &timeout) && timeout.Timeout() {
				t.Fatal("the silent connection was kept")
			}
			break
		}
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("closed after %s", elapsed)
	}
}
