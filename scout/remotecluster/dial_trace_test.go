// dial_trace_test.go pins what the health check learns about a tunnel dial:
// through a real net/http transport, a request that times out while
// the agent is silent ends with a bare deadline — the dial's own error is lost
// — and the trace in the request context still says which hop was silent. It
// also pins that a gateway which never answers is cut off by the connect
// timeout and releases its tunnel slot, and that a completed dial reports the
// connected stage and gives its slot back once its stream is over.
package remotecluster

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/kubernetes"
)

const traceGateway = "gateway.test:50055"

func traceTestDialer(t *testing.T, connectTimeout time.Duration, behavior dialBehavior) (*GatewayDialerResolver, ContextDialer) {
	t.Helper()
	resolver := testGatewayDialerResolver(t, 1)
	resolver.cfg.TunnelConnectTimeout = connectTimeout
	gateways := newFakeGateways(t)
	gateways.serve(traceGateway, behavior)
	gateways.install(resolver)
	dialer, err := resolver.ResolveDialer(context.Background(), testAccessSnapshot(4), kubernetes.RemoteRestConfigProfileRequest)
	if err != nil {
		t.Fatal(err)
	}
	return resolver, dialer
}

func activeTunnels(resolver *GatewayDialerResolver) int {
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	return resolver.activeCount
}

func waitNoActiveTunnels(t *testing.T, resolver *GatewayDialerResolver) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for activeTunnels(resolver) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d tunnel slot(s) kept", activeTunnels(resolver))
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestDialTrace_SilentAgentBehindNetHTTP(t *testing.T) {
	agentWaitEnded := make(chan struct{})
	_, dialer := traceTestDialer(t, 5*time.Second, func(stream controlv1.AgentTunnelDialService_DialServer, open *controlv1.AgentTunnelOpen) error {
		defer close(agentWaitEnded)
		return answerThenWait(stream, open)
	})
	transport := &http.Transport{DialContext: dialer.DialContext}
	defer transport.CloseIdleConnections()

	trace := &DialTrace{}
	ctx, cancel := context.WithTimeout(WithDialTrace(context.Background(), trace), time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://route.test:6443/readyz", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = transport.RoundTrip(request)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("request error = %v, want a bare deadline", err)
	}
	if stage := trace.Stage(); stage != DialStageAgent {
		t.Fatalf("stage = %d, want the agent stage (%d)", stage, DialStageAgent)
	}
	select {
	case <-agentWaitEnded:
		t.Fatal("net/http cancelled the dial with its request; the trace is what tells the hops apart")
	default:
	}
}

func TestDialTrace_SilentGatewayIsCutOffByTheConnectTimeout(t *testing.T) {
	resolver, dialer := traceTestDialer(t, 100*time.Millisecond, silent)
	trace := &DialTrace{}
	started := time.Now()
	_, err := dialer.DialContext(WithDialTrace(context.Background(), trace), "tcp", "route.test:6443")
	if !errors.Is(err, ErrTunnelGatewayUnreachable) {
		t.Fatalf("dial error = %v, want the gateway sentinel", err)
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("a silent gateway held the dial for %s", elapsed)
	}
	if stage := trace.Stage(); stage != DialStageGateway {
		t.Fatalf("stage = %d, want the gateway stage (%d)", stage, DialStageGateway)
	}
	waitNoActiveTunnels(t, resolver)
}

func TestDialTrace_ConnectedDialAndStreamEnd(t *testing.T) {
	resolver, dialer := traceTestDialer(t, time.Second, openAndEcho)
	trace := &DialTrace{}
	conn, err := dialer.DialContext(WithDialTrace(context.Background(), trace), "tcp", "route.test:6443")
	if err != nil {
		t.Fatal(err)
	}
	if stage := trace.Stage(); stage != DialStageConnected {
		t.Fatalf("stage = %d, want connected (%d)", stage, DialStageConnected)
	}
	if activeTunnels(resolver) != 1 {
		t.Fatalf("an open connection holds %d slots, want 1", activeTunnels(resolver))
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 4)
	if _, err := conn.Read(buffer); err != nil || string(buffer) != "ping" {
		t.Fatalf("echo = %q, %v", buffer, err)
	}
	_ = conn.Close()
	waitNoActiveTunnels(t, resolver)
}
