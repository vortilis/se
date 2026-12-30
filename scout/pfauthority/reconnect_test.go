// reconnect_test.go: a scout-pf whose authority connection is pinned to a
// replica that lost leadership opens a new one on the "not leader" refusal
// (unary calls and the policy feed), paced; and a feed that was delivering is
// reopened at once, so new work does not wait a reconnect interval.
package pfauthority

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"vortilis.com/vorpilot/internal/core/session"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
)

func TestIsNotLeader(t *testing.T) {
	cases := map[string]struct {
		err  error
		want bool
	}{
		"the refusal":                 {errNotLeader(), true},
		"wrapped":                     {fmt.Errorf("touch: %w", errNotLeader()), true},
		"an older leader (text only)": {status.Error(codes.Unavailable, notLeaderMessage), true},
		"another Unavailable":         {status.Error(codes.Unavailable, "connection refused"), false},
		"the text with another code":  {status.Error(codes.Internal, notLeaderMessage), false},
		"not a status":                {errors.New(notLeaderMessage), false},
		"no error":                    {nil, false},
		"a closing transport":         {status.Error(codes.Unavailable, "transport is closing"), false},
	}
	for name, tc := range cases {
		if got := IsNotLeader(tc.err); got != tc.want {
			t.Errorf("%s: IsNotLeader = %v, want %v", name, got, tc.want)
		}
	}
}

func TestBindEpochRefusesWithTheReason(t *testing.T) {
	_, _, err := bindEpoch(context.Background(), nil)
	if !IsNotLeader(err) {
		t.Fatalf("bindEpoch without a provider = %v, want the not-leader refusal", err)
	}
	st, _ := status.FromError(err)
	if len(st.Details()) != 1 {
		t.Fatalf("refusal details = %v, want the ErrorInfo", st.Details())
	}
}

// fakeAuthority is a replica: a follower refuses everything, a leader serves.
type fakeAuthority struct {
	controlv1.UnimplementedPortForwardAuthorityServiceServer
	leader bool
	calls  atomic.Int32
}

func (f *fakeAuthority) TouchPortForwards(context.Context, *controlv1.TouchPortForwardsRequest) (*controlv1.TouchPortForwardsResponse, error) {
	f.calls.Add(1)
	if !f.leader {
		return nil, errNotLeader()
	}
	return &controlv1.TouchPortForwardsResponse{AuthorityEpoch: "leader"}, nil
}

func (f *fakeAuthority) WatchPortForwardPolicy(_ *controlv1.WatchPortForwardPolicyRequest, stream controlv1.PortForwardAuthorityService_WatchPortForwardPolicyServer) error {
	f.calls.Add(1)
	if !f.leader {
		return errNotLeader()
	}
	if err := stream.Send(policySnapshot("leader", 1, true)); err != nil {
		return err
	}
	<-stream.Context().Done()
	return nil
}

// serveAuthority runs a replica on a loopback port.
func serveAuthority(t *testing.T, replica *fakeAuthority) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	controlv1.RegisterPortForwardAuthorityServiceServer(server, replica)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return listener.Addr().String()
}

// pinnedClient stands in for the Service: its first connection goes to the
// former leader (what an open connection stays pinned to), every later one to
// the current leader.
func pinnedClient(t *testing.T, formerLeader, leader string) (*Client, *atomic.Int32, *time.Time) {
	t.Helper()
	var opened atomic.Int32
	clock := time.Unix(1000, 0)
	client, err := newReconnectingClient(func() (*grpc.ClientConn, error) {
		address := leader
		if opened.Add(1) == 1 {
			address = formerLeader
		}
		return grpc.NewClient(address, grpc.WithTransportCredentials(insecure.NewCredentials()))
	}, time.Second, 4)
	if err != nil {
		t.Fatal(err)
	}
	client.now = func() time.Time { return clock }
	t.Cleanup(func() { _ = client.Close() })
	return client, &opened, &clock
}

func TestClient_NotLeaderOpensANewConnectionToTheLeader(t *testing.T) {
	former, current := &fakeAuthority{}, &fakeAuthority{leader: true}
	client, opened, _ := pinnedClient(t, serveAuthority(t, former), serveAuthority(t, current))
	firstConn := client.conn

	if _, err := client.TouchPortForwards(context.Background(), &controlv1.TouchPortForwardsRequest{}); !IsNotLeader(err) {
		t.Fatalf("first touch = %v, want the former leader's refusal", err)
	}
	response, err := client.TouchPortForwards(context.Background(), &controlv1.TouchPortForwardsRequest{})
	if err != nil || response.GetAuthorityEpoch() != "leader" {
		t.Fatalf("touch after the refusal = %v, %v; want the leader's answer", response, err)
	}
	if opened.Load() != 2 || current.calls.Load() != 1 {
		t.Fatalf("connections opened %d (want 2), leader calls %d (want 1)", opened.Load(), current.calls.Load())
	}
	if state := firstConn.GetState(); state != connectivity.Shutdown {
		t.Fatalf("the pinned connection is %v, want it closed", state)
	}
}

func TestClient_ReconnectsArePaced(t *testing.T) {
	former := serveAuthority(t, &fakeAuthority{})
	// Both connections reach a follower: every call is refused.
	client, opened, clock := pinnedClient(t, former, former)
	for range 3 {
		_, _ = client.TouchPortForwards(context.Background(), &controlv1.TouchPortForwardsRequest{})
	}
	if opened.Load() != 2 {
		t.Fatalf("connections opened %d within one RPC timeout, want 2 (the first and one reconnect)", opened.Load())
	}
	*clock = clock.Add(time.Second)
	_, _ = client.TouchPortForwards(context.Background(), &controlv1.TouchPortForwardsRequest{})
	if opened.Load() != 3 {
		t.Fatalf("connections opened %d after the RPC timeout, want 3", opened.Load())
	}
}

func TestClient_AFeedRefusedByAFollowerReconnects(t *testing.T) {
	client, opened, _ := pinnedClient(t, serveAuthority(t, &fakeAuthority{}), serveAuthority(t, &fakeAuthority{leader: true}))

	refused, err := client.Subscribe(context.Background(), &controlv1.WatchPortForwardPolicyRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := <-refused.Events(); ok {
		t.Fatal("the former leader delivered an event")
	}
	refused.Unsubscribe()
	if opened.Load() != 2 {
		t.Fatalf("connections opened %d after the refused feed, want 2", opened.Load())
	}

	feed, err := client.Subscribe(context.Background(), &controlv1.WatchPortForwardPolicyRequest{})
	if err != nil {
		t.Fatal(err)
	}
	defer feed.Unsubscribe()
	select {
	case event := <-feed.Events():
		if event.GetAuthorityEpoch() != "leader" {
			t.Fatalf("event from %q, want the leader", event.GetAuthorityEpoch())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the leader's feed delivered nothing")
	}
}

func TestClient_ClosedClientDoesNotReconnect(t *testing.T) {
	client, opened, _ := pinnedClient(t, serveAuthority(t, &fakeAuthority{}), serveAuthority(t, &fakeAuthority{leader: true}))
	_ = client.Close()
	client.observe(errNotLeader())
	if opened.Load() != 1 {
		t.Fatalf("a closed client opened %d connections, want 1", opened.Load())
	}
}

// The authority recycles connections every MaxConnectionAge: each feed lives
// long and ends. Every one of them must reopen at once — not every other one.
func TestConsumer_ReopensEveryLongLivedFeedAtOnce(t *testing.T) {
	var mu sync.Mutex
	subscriptions := 0
	clock := time.Unix(5000, 0)
	client := &FakeAuthorityClient{
		SubscribeFunc: func(context.Context, *controlv1.WatchPortForwardPolicyRequest) (PolicySubscription, error) {
			mu.Lock()
			subscriptions++
			clock = clock.Add(2 * time.Hour) // the feed lives past the reconnect interval
			mu.Unlock()
			events := make(chan *controlv1.WatchPortForwardPolicyResponse, 1)
			events <- policySnapshot("epoch", 1, true)
			close(events)
			return &FakePolicySubscription{EventChannel: events}, nil
		},
		ReconcileFunc: func(context.Context, *controlv1.ReconcilePortForwardsRequest) (*controlv1.ReconcilePortForwardsResponse, error) {
			return &controlv1.ReconcilePortForwardsResponse{AuthorityEpoch: "epoch", SnapshotSequence: 1, DeploymentAllowed: true}, nil
		},
	}
	consumer, err := NewConsumer("pf", client, NewCache(time.Minute, time.Minute),
		&FakeActiveSessionSnapshot{SnapshotFunc: func() []controlv1.ActivePortForward { return nil }},
		&FakeSessionFinalizer{FinalizeFunc: func(string, session.FinalizeReason) session.FinalizeResult { return session.FinalizeResult{} },
			ShutdownFunc: func(context.Context) error { return nil }},
		testReconcileObserver{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	consumer.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return clock
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { consumer.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	deadline := time.After(5 * time.Second)
	for {
		mu.Lock()
		count := subscriptions
		mu.Unlock()
		if count >= 4 {
			return
		}
		select {
		case <-deadline:
			t.Fatalf("long-lived feeds reopened %d times in 5s, want each at once (reconnect interval: 1h)", count)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// The listener must accept the client's pings with room for jitter, or every
// connection earns a too_many_pings GOAWAY.
func TestKeepalivePingsAreAccepted(t *testing.T) {
	if keepaliveEnforcementMinTime*2 > clientKeepaliveTime {
		t.Fatalf("enforcement %s leaves no room below the client's ping interval %s", keepaliveEnforcementMinTime, clientKeepaliveTime)
	}
	if clientKeepaliveTime+clientKeepaliveTimeout > time.Minute {
		t.Fatalf("a dead authority connection fails only after %s", clientKeepaliveTime+clientKeepaliveTimeout)
	}
}

func TestAuthorityKeepaliveRecyclesConnections(t *testing.T) {
	on := authorityKeepalive(pfconfig.AuthorityConfig{MaxConnectionAge: 10 * time.Minute})
	if on.MaxConnectionAge != 10*time.Minute || on.MaxConnectionAgeGrace != maxConnectionAgeGrace || on.Timeout != grpcDefaultKeepaliveTimeout {
		t.Fatalf("keepalive with an age = %+v", on)
	}
	off := authorityKeepalive(pfconfig.AuthorityConfig{})
	if off.MaxConnectionAge != 0 || off.MaxConnectionAgeGrace != 0 {
		t.Fatalf("keepalive with age 0 = %+v, want no recycling", off)
	}
}

// A feed that was delivering and ends (a recycled connection, a leadership
// move) is reopened at once — not after the reconnect interval — but not
// twice in a row.
func TestConsumer_ReopensADeliveringFeedAtOnce(t *testing.T) {
	var mu sync.Mutex
	var subscribed []time.Time
	client := &FakeAuthorityClient{
		SubscribeFunc: func(context.Context, *controlv1.WatchPortForwardPolicyRequest) (PolicySubscription, error) {
			mu.Lock()
			subscribed = append(subscribed, time.Now())
			mu.Unlock()
			events := make(chan *controlv1.WatchPortForwardPolicyResponse, 1)
			events <- policySnapshot("epoch", 1, true)
			close(events) // the feed ends right after delivering
			return &FakePolicySubscription{EventChannel: events}, nil
		},
		ReconcileFunc: func(context.Context, *controlv1.ReconcilePortForwardsRequest) (*controlv1.ReconcilePortForwardsResponse, error) {
			return &controlv1.ReconcilePortForwardsResponse{AuthorityEpoch: "epoch", SnapshotSequence: 1, DeploymentAllowed: true}, nil
		},
	}
	consumer, err := NewConsumer("pf", client, NewCache(time.Minute, time.Minute),
		&FakeActiveSessionSnapshot{SnapshotFunc: func() []controlv1.ActivePortForward { return nil }},
		&FakeSessionFinalizer{FinalizeFunc: func(string, session.FinalizeReason) session.FinalizeResult { return session.FinalizeResult{} },
			ShutdownFunc: func(context.Context) error { return nil }},
		testReconcileObserver{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { consumer.Run(ctx); close(done) }()

	deadline := time.After(5 * time.Second)
	for {
		mu.Lock()
		count := len(subscribed)
		mu.Unlock()
		if count >= 2 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("the feed was reopened %d times in 5s, want 2 at once (reconnect interval: 1h)", count)
		case <-time.After(10 * time.Millisecond):
		}
	}
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	count := len(subscribed)
	mu.Unlock()
	cancel()
	<-done
	if count != 2 {
		t.Fatalf("the feed was opened %d times, want 2: the third waits the reconnect interval", count)
	}
}
