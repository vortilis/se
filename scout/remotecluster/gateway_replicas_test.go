// gateway_replicas_test.go pins how one dial uses several gateway replicas:
// it moves on from a replica that has no usable agent
// connection, is draining, is older, or cannot be reached; stops on a failure
// another replica cannot fix; reports no agent connected anywhere only when
// every listed replica said so; tries each replica at most once; gives a silent
// replica at most its share of the budget; falls back to the Service address
// without a replica list; keeps one connection per replica, which a replica
// leaving DNS closes only once it carries nothing; and caches the list for the
// refresh interval.
package remotecluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
	"vortilis.com/vorpilot/internal/kubernetes"
)

func staticReplicas(hosts ...string) *gatewayReplicas {
	return &gatewayReplicas{
		host: "replicas.test", port: "8055", refresh: time.Minute, now: time.Now,
		lookup: func(context.Context, string) ([]string, error) { return hosts, nil },
	}
}

// changingReplicas answers whatever hosts holds at each lookup.
type changingReplicas struct {
	mu    sync.Mutex
	hosts []string
}

func (c *changingReplicas) set(hosts ...string) {
	c.mu.Lock()
	c.hosts = hosts
	c.mu.Unlock()
}

func (c *changingReplicas) replicas() *gatewayReplicas {
	return &gatewayReplicas{
		host: "replicas.test", port: "8055", refresh: time.Nanosecond, now: time.Now,
		lookup: func(context.Context, string) ([]string, error) {
			c.mu.Lock()
			defer c.mu.Unlock()
			return append([]string(nil), c.hosts...), nil
		},
	}
}

// attempts records the replicas a dial tried, in order.
type attempts struct {
	mu      sync.Mutex
	targets []string
}

func (a *attempts) record(target string, behavior dialBehavior) dialBehavior {
	return func(stream controlv1.AgentTunnelDialService_DialServer, open *controlv1.AgentTunnelOpen) error {
		a.mu.Lock()
		a.targets = append(a.targets, target)
		a.mu.Unlock()
		return behavior(stream, open)
	}
}

func (a *attempts) snapshot() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.targets...)
}

// replicaDialer wires a resolver over fake replicas: behaviors maps each
// address to how it answers (absent: nothing listens there).
func replicaDialer(t *testing.T, replicas *gatewayReplicas, tried *attempts, behaviors map[string]dialBehavior) (*GatewayDialerResolver, ContextDialer, *fakeGateways) {
	t.Helper()
	resolver := testGatewayDialerResolver(t, 4)
	resolver.cfg.TunnelConnectTimeout = 2 * time.Second
	resolver.replicas = replicas
	gateways := newFakeGateways(t)
	for address, behavior := range behaviors {
		gateways.serve(address, tried.record(address, behavior))
	}
	gateways.install(resolver)
	dialer, err := resolver.ResolveDialer(context.Background(), testAccessSnapshot(4), kubernetes.RemoteRestConfigProfileRequest)
	if err != nil {
		t.Fatal(err)
	}
	return resolver, dialer, gateways
}

func assertNoRepeats(t *testing.T, targets []string) {
	t.Helper()
	seen := map[string]bool{}
	for _, target := range targets {
		if seen[target] {
			t.Fatalf("replica %s tried twice in one dial: %v", target, targets)
		}
		seen[target] = true
	}
}

func refusal(code codes.Code, reason tunnelwire.Reason) dialBehavior {
	return refuse(tunnelwire.Error(code, reason, "refused"))
}

func TestGatewayDialer_MovesOnFromReplicasThatCannotServe(t *testing.T) {
	tried := &attempts{}
	_, dialer, _ := replicaDialer(t, staticReplicas("10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"), tried, map[string]dialBehavior{
		"10.0.0.1:8055": refusal(codes.Unavailable, tunnelwire.ReasonNoAgent),
		// 10.0.0.2: nothing listens (a replica going away)
		"10.0.0.3:8055": openAndEcho,
		"10.0.0.4:8055": refusal(codes.ResourceExhausted, tunnelwire.ReasonStreamLimit),
		"10.0.0.5:8055": func(controlv1.AgentTunnelDialService_DialServer, *controlv1.AgentTunnelOpen) error {
			// Refused before its headers: draining, or an older gateway.
			return tunnelwire.Error(codes.Unavailable, tunnelwire.ReasonGatewayDraining, "draining")
		},
	})
	conn, err := dialer.DialContext(context.Background(), "tcp", "route.test:6443")
	if err != nil {
		t.Fatalf("dial through the replica with the agent failed: %v", err)
	}
	defer conn.Close()
	targets := tried.snapshot()
	if targets[len(targets)-1] != "10.0.0.3:8055" {
		t.Fatalf("dial stopped at %v", targets)
	}
	assertNoRepeats(t, targets)
}

func TestGatewayDialer_OlderGatewayIsAnotherReplica(t *testing.T) {
	tried := &attempts{}
	unimplemented := func(controlv1.AgentTunnelDialService_DialServer, *controlv1.AgentTunnelOpen) error {
		return status.Error(codes.Unimplemented, "unknown service")
	}
	_, dialer, _ := replicaDialer(t, staticReplicas("10.0.0.1", "10.0.0.2"), tried, map[string]dialBehavior{
		"10.0.0.1:8055": unimplemented, "10.0.0.2:8055": unimplemented,
	})
	_, err := dialer.DialContext(context.Background(), "tcp", "route.test:6443")
	if status.Code(err) != codes.Unimplemented {
		t.Fatalf("dial error = %v", err)
	}
	if targets := tried.snapshot(); len(targets) != 2 {
		t.Fatalf("an older gateway was not passed over: %v", targets)
	}
}

func TestGatewayDialer_StopsOnAFailureAnotherReplicaCannotFix(t *testing.T) {
	tried := &attempts{}
	failed := refusal(codes.Unavailable, tunnelwire.ReasonAgentDialFailed)
	resolver, dialer, _ := replicaDialer(t, staticReplicas("10.0.0.1", "10.0.0.2"), tried, map[string]dialBehavior{
		"10.0.0.1:8055": failed, "10.0.0.2:8055": failed,
	})
	if _, err := dialer.DialContext(context.Background(), "tcp", "route.test:6443"); tunnelwire.ReasonOf(err) != tunnelwire.ReasonAgentDialFailed {
		t.Fatalf("dial error = %v", err)
	}
	if targets := tried.snapshot(); len(targets) != 1 {
		t.Fatalf("dial retried a failure of the agent's own API dial: %v", targets)
	}
	waitNoActiveTunnels(t, resolver)
}

func TestGatewayDialer_NoReplicaHasTheAgent(t *testing.T) {
	tried := &attempts{}
	noAgent := refusal(codes.Unavailable, tunnelwire.ReasonNoAgent)
	_, dialer, _ := replicaDialer(t, staticReplicas("10.0.0.1", "10.0.0.2", "10.0.0.3"), tried, map[string]dialBehavior{
		"10.0.0.1:8055": noAgent, "10.0.0.2:8055": noAgent, "10.0.0.3:8055": noAgent,
	})
	trace := &DialTrace{}
	_, err := dialer.DialContext(WithDialTrace(context.Background(), trace), "tcp", "route.test:6443")
	if tunnelwire.ReasonOf(err) != tunnelwire.ReasonNoAgent || !errors.Is(err, ErrTunnelAgentNotConnected) {
		t.Fatalf("dial error = %v, want NO_AGENT from every replica", err)
	}
	targets := tried.snapshot()
	if len(targets) != 3 {
		t.Fatalf("tried %v, want every replica once", targets)
	}
	assertNoRepeats(t, targets)
	if stage := trace.Stage(); stage != DialStageAgent {
		t.Fatalf("stage = %d, want the agent stage of the last attempt", stage)
	}
}

// A replica that did not serve, or could not be reached, may hold the agent's
// connection: whatever order the replicas are tried in, its refusal is the
// dial's, and NO_AGENT from the others does not say no agent is connected.
func TestGatewayDialer_NoAgentGivesWayToAnotherRefusal(t *testing.T) {
	noAgent := refusal(codes.Unavailable, tunnelwire.ReasonNoAgent)
	for name, test := range map[string]struct {
		other   dialBehavior // at 10.0.0.2; nil: nothing listens there
		matches func(error) bool
	}{
		"stream limit": {
			other:   refusal(codes.ResourceExhausted, tunnelwire.ReasonStreamLimit),
			matches: func(err error) bool { return tunnelwire.ReasonOf(err) == tunnelwire.ReasonStreamLimit },
		},
		"unreachable": {
			matches: func(err error) bool { return errors.Is(err, ErrTunnelGatewayUnreachable) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			behaviors := map[string]dialBehavior{"10.0.0.1:8055": noAgent, "10.0.0.3:8055": noAgent}
			if test.other != nil {
				behaviors["10.0.0.2:8055"] = test.other
			}
			// The order is random; a dialer of its own each time, since one
			// that kept its connections tries a never-READY replica last.
			for range 5 {
				_, dialer, _ := replicaDialer(t, staticReplicas("10.0.0.1", "10.0.0.2", "10.0.0.3"), &attempts{}, behaviors)
				_, err := dialer.DialContext(context.Background(), "tcp", "route.test:6443")
				if !test.matches(err) || errors.Is(err, ErrTunnelAgentNotConnected) {
					t.Fatalf("dial error = %v", err)
				}
			}
		})
	}
}

// The rule over every order of answers, including a connect budget that ran
// out before the last listed replica: NO_AGENT then says nothing of the rest.
func TestReplicaRefusals(t *testing.T) {
	noAgent := fmt.Errorf("dial remote cluster through tunnel: %w", tunnelwire.Error(codes.Unavailable, tunnelwire.ReasonNoAgent, "refused"))
	limit := tunnelwire.Error(codes.ResourceExhausted, tunnelwire.ReasonStreamLimit, "refused")
	unreachable := fmt.Errorf("%w: connect", ErrTunnelGatewayUnreachable)
	listed := []dialTarget{{address: "a", cached: true}, {address: "b", cached: true}, {address: "c", cached: true}}
	service := []dialTarget{{address: "gateway"}}
	for _, tt := range []struct {
		name     string
		targets  []dialTarget
		answers  []error
		want     error
		anywhere bool
	}{
		{"every listed replica has no agent", listed, []error{noAgent, noAgent, noAgent}, noAgent, true},
		{"budget out before the last replica", listed, []error{noAgent, noAgent}, noAgent, false},
		{"another refusal before", listed, []error{limit, noAgent, noAgent}, limit, false},
		{"another refusal after", listed, []error{noAgent, unreachable, noAgent}, unreachable, false},
		{"the last refusal is not NO_AGENT", listed, []error{noAgent, limit}, limit, false},
		{"the Service address alone", service, []error{noAgent}, noAgent, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var refusals replicaRefusals
			for _, answer := range tt.answers {
				refusals.add(answer)
			}
			err := refusals.result(tt.targets)
			if !errors.Is(err, tt.want) || errors.Is(err, ErrTunnelAgentNotConnected) != tt.anywhere {
				t.Fatalf("result = %v, want %v (anywhere %v)", err, tt.want, tt.anywhere)
			}
		})
	}
	var none replicaRefusals
	if err := none.result(nil); err == nil {
		t.Fatal("a dial that tried nothing must fail")
	}
}

// The Service address is one replica: its NO_AGENT says nothing of the others.
func TestGatewayDialer_NoAgentAtTheServiceAddressIsNotEverywhere(t *testing.T) {
	unresolvable := &gatewayReplicas{
		host: "replicas.test", port: "8055", refresh: time.Minute, now: time.Now,
		lookup: func(context.Context, string) ([]string, error) { return nil, errors.New("no such host") },
	}
	_, dialer, _ := replicaDialer(t, unresolvable, &attempts{}, map[string]dialBehavior{
		"gateway.test:50055": refusal(codes.Unavailable, tunnelwire.ReasonNoAgent),
	})
	_, err := dialer.DialContext(context.Background(), "tcp", "route.test:6443")
	if tunnelwire.ReasonOf(err) != tunnelwire.ReasonNoAgent || errors.Is(err, ErrTunnelAgentNotConnected) {
		t.Fatalf("dial error = %v, want a plain NO_AGENT", err)
	}
}

// Once a replica answered, its agent gets the whole budget: a silent agent
// ends the dial, and the next replica is not tried.
func TestGatewayDialer_SilentAgentSpendsTheWholeBudget(t *testing.T) {
	tried := &attempts{}
	resolver, dialer, _ := replicaDialer(t, staticReplicas("10.0.0.1", "10.0.0.2"), tried, map[string]dialBehavior{
		"10.0.0.1:8055": answerThenWait, "10.0.0.2:8055": answerThenWait,
	})
	resolver.cfg.TunnelConnectTimeout = 100 * time.Millisecond
	started := time.Now()
	if _, err := dialer.DialContext(context.Background(), "tcp", "route.test:6443"); err == nil {
		t.Fatal("a silent agent answered")
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("the dial took %s, beyond one connect budget", elapsed)
	}
	if targets := tried.snapshot(); len(targets) != 1 {
		t.Fatalf("tried %v after the budget ran out", targets)
	}
}

// A replica that does not answer at all gets at most its share of the budget:
// a dead replica still listed must not eat it all.
func TestGatewayDialer_SilentReplicaGetsItsShare(t *testing.T) {
	previous := replicaAttemptBound
	replicaAttemptBound = 100 * time.Millisecond
	t.Cleanup(func() { replicaAttemptBound = previous })
	tried := &attempts{}
	_, dialer, _ := replicaDialer(t, staticReplicas("10.0.0.1", "10.0.0.2"), tried, map[string]dialBehavior{
		"10.0.0.1:8055": silent, "10.0.0.2:8055": silent,
	})
	trace := &DialTrace{}
	started := time.Now()
	_, err := dialer.DialContext(WithDialTrace(context.Background(), trace), "tcp", "route.test:6443")
	if !errors.Is(err, ErrTunnelGatewayUnreachable) {
		t.Fatalf("dial error = %v", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("two silent replicas held the dial for %s", elapsed)
	}
	if targets := tried.snapshot(); len(targets) != 2 {
		t.Fatalf("tried %v, want both replicas", targets)
	}
	if stage := trace.Stage(); stage != DialStageGateway {
		t.Fatalf("stage = %d, want the gateway stage", stage)
	}
}

// Without a replica list a dial goes to the Service address, on a connection
// of its own: a kept one would pin every dial to one replica.
func TestGatewayDialer_FallsBackToTheServiceAddressWithoutAKeptConnection(t *testing.T) {
	tried := &attempts{}
	unresolvable := &gatewayReplicas{
		host: "replicas.test", port: "8055", refresh: time.Minute, now: time.Now,
		lookup: func(context.Context, string) ([]string, error) { return nil, errors.New("no such host") },
	}
	resolver, dialer, gateways := replicaDialer(t, unresolvable, tried, map[string]dialBehavior{"gateway.test:50055": openAndEcho})
	for range 2 {
		conn, err := dialer.DialContext(context.Background(), "tcp", "route.test:6443")
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
	}
	if targets := tried.snapshot(); len(targets) != 2 || targets[0] != "gateway.test:50055" {
		t.Fatalf("targets = %v, want the Service address", targets)
	}
	if got := gateways.connections("gateway.test:50055"); got != 2 {
		t.Fatalf("%d connection(s) to the Service address, want one per dial", got)
	}
	waitNoActiveTunnels(t, resolver)
}

// Dials through one replica share one kept connection.
func TestGatewayDialer_KeepsOneConnectionPerReplica(t *testing.T) {
	tried := &attempts{}
	_, dialer, gateways := replicaDialer(t, staticReplicas("10.0.0.1"), tried, map[string]dialBehavior{"10.0.0.1:8055": openAndEcho})
	for range 3 {
		conn, err := dialer.DialContext(context.Background(), "tcp", "route.test:6443")
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
	}
	if got := gateways.connections("10.0.0.1:8055"); got != 1 {
		t.Fatalf("%d connections to one replica, want 1", got)
	}
}

// A replica leaving DNS takes no new dial, but its streams go on: its
// connection closes once it carries nothing; back in DNS, an address
// with a live connection reuses it.
func TestGatewayDialer_ReplicaOutOfDNSKeepsItsStreams(t *testing.T) {
	dns := &changingReplicas{}
	dns.set("10.0.0.1")
	tried := &attempts{}
	resolver, dialer, gateways := replicaDialer(t, dns.replicas(), tried, map[string]dialBehavior{
		"10.0.0.1:8055": openAndEcho, "10.0.0.2:8055": openAndEcho,
	})
	first, err := dialer.DialContext(context.Background(), "tcp", "route.test:6443")
	if err != nil {
		t.Fatal(err)
	}
	dns.set("10.0.0.2")
	second, err := dialer.DialContext(context.Background(), "tcp", "route.test:6443")
	if err != nil {
		t.Fatal(err)
	}
	if targets := tried.snapshot(); targets[len(targets)-1] != "10.0.0.2:8055" {
		t.Fatalf("a dial went to the replica out of DNS: %v", targets)
	}
	echo(t, first, "still here") // the stream through the replica out of DNS lives
	dns.set("10.0.0.1", "10.0.0.2")
	third, err := dialer.DialContext(context.Background(), "tcp", "route.test:6443")
	if err != nil {
		t.Fatal(err)
	}
	if got := gateways.connections("10.0.0.1:8055"); got != 1 {
		t.Fatalf("%d connections to the returning replica, want its kept one", got)
	}
	for _, conn := range []io.Closer{first, second, third} {
		_ = conn.Close()
	}
	dns.set("10.0.0.2")
	resolver.gatewayTargets(context.Background()) // a dial would sync the list
	deadline := time.Now().Add(2 * time.Second)
	for {
		resolver.conns.mu.Lock()
		_, kept := resolver.conns.conns["10.0.0.1:8055"]
		resolver.conns.mu.Unlock()
		if !kept {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the empty connection of a replica out of DNS was kept")
		}
		time.Sleep(5 * time.Millisecond)
		resolver.gatewayTargets(context.Background())
	}
}

func echo(t *testing.T, conn io.ReadWriter, message string) {
	t.Helper()
	if _, err := conn.Write([]byte(message)); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, len(message))
	if _, err := io.ReadFull(conn, buffer); err != nil || string(buffer) != message {
		t.Fatalf("echo = %q, %v", buffer, err)
	}
}

func TestMayTryNextReplica(t *testing.T) {
	for _, tt := range []struct {
		err  error
		want bool
	}{
		{ErrTunnelGatewayUnreachable, true},
		{tunnelwire.Error(codes.Unavailable, tunnelwire.ReasonNoAgent, ""), true},
		{tunnelwire.Error(codes.Unavailable, tunnelwire.ReasonGatewayDraining, ""), true},
		{tunnelwire.Error(codes.ResourceExhausted, tunnelwire.ReasonStreamLimit, ""), true},
		{tunnelwire.Error(codes.DeadlineExceeded, tunnelwire.ReasonAgentTimeout, ""), true},
		{status.Error(codes.Unimplemented, "older gateway"), true},
		{status.Error(codes.Unavailable, "GOAWAY before opened"), true},
		{tunnelwire.Error(codes.Unavailable, tunnelwire.ReasonAgentDialFailed, ""), false},
		{context.DeadlineExceeded, false},
		{errors.New("boom"), false},
	} {
		if got := mayTryNextReplica(tt.err); got != tt.want {
			t.Errorf("mayTryNextReplica(%v) = %v, want %v", tt.err, got, tt.want)
		}
	}
}

func TestGatewayReplicas_CachesForTheRefreshInterval(t *testing.T) {
	now := time.Unix(0, 0)
	lookups := 0
	answer := []string{"10.0.0.1"}
	var failure error
	replicas := &gatewayReplicas{
		host: "replicas.test", port: "8055", refresh: 5 * time.Second, now: func() time.Time { return now },
		lookup: func(context.Context, string) ([]string, error) { lookups++; return answer, failure },
	}
	replicas.shuffled(context.Background())
	now = now.Add(4 * time.Second)
	if got := replicas.shuffled(context.Background()); lookups != 1 || len(got) != 1 || got[0] != "10.0.0.1:8055" {
		t.Fatalf("within the refresh: %d lookup(s), %v", lookups, got)
	}
	now = now.Add(2 * time.Second)
	answer = []string{"10.0.0.1", "fd00::2"}
	if got := replicas.shuffled(context.Background()); lookups != 2 || len(got) != 2 {
		t.Fatalf("after the refresh: %d lookup(s), %v", lookups, got)
	}
	now = now.Add(6 * time.Second)
	failure = errors.New("dns down")
	if got := replicas.shuffled(context.Background()); len(got) != 2 {
		t.Fatalf("a failed refresh dropped the last list: %v", got)
	}
	now = now.Add(time.Second)
	if replicas.shuffled(context.Background()); lookups != 3 {
		t.Fatalf("a failed refresh was retried at once (%d lookups): every dial would wait on DNS", lookups)
	}
}

// While one dial refreshes the list, the others use the list they have
// instead of queueing behind the lookup.
func TestGatewayReplicas_RefreshDoesNotBlockOtherDials(t *testing.T) {
	now := time.Unix(0, 0)
	var clock sync.Mutex
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	calls := 0
	replicas := &gatewayReplicas{
		host: "replicas.test", port: "8055", refresh: 5 * time.Second,
		now: func() time.Time { clock.Lock(); defer clock.Unlock(); return now },
		lookup: func(ctx context.Context, _ string) ([]string, error) {
			calls++
			if calls == 1 {
				return []string{"10.0.0.1"}, nil
			}
			started <- struct{}{}
			<-release
			return []string{"10.0.0.2"}, nil
		},
	}
	replicas.shuffled(context.Background())
	clock.Lock()
	now = now.Add(time.Minute)
	clock.Unlock()
	refreshed := make(chan []string, 1)
	go func() { refreshed <- replicas.shuffled(context.Background()) }()
	<-started
	if got := replicas.shuffled(context.Background()); len(got) != 1 || got[0] != "10.0.0.1:8055" {
		t.Fatalf("a dial during the refresh got %v, want the previous list at once", got)
	}
	close(release)
	if got := <-refreshed; len(got) != 1 || got[0] != "10.0.0.2:8055" {
		t.Fatalf("refreshed list = %v", got)
	}
}

func TestNewGatewayReplicasNeedsHostAndPort(t *testing.T) {
	for _, address := range []string{"replicas.test", ":8055", "replicas.test:"} {
		if _, err := newGatewayReplicas(address, time.Second); err == nil {
			t.Fatalf("%q accepted", address)
		}
	}
}
