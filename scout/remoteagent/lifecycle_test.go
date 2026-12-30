// lifecycle_test.go pins how the control stream of a served identity ends:
// a gateway replica going away only reopens the stream — the tunnel
// keeps its connections to the other replicas — while an answer the gateway
// gives this identity (refused, revoked, removed, a different identity) ends
// serving it so the caller recovers.
package remoteagent

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
)

// scriptedStream answers with responses, then ends with end.
type scriptedStream struct {
	grpc.ClientStream
	responses []*agentv1.WatchLifecycleResponse
	end       error
}

func (s *scriptedStream) Recv() (*agentv1.WatchLifecycleResponse, error) {
	if len(s.responses) == 0 {
		return nil, s.end
	}
	next := s.responses[0]
	s.responses = s.responses[1:]
	return next, nil
}

// scriptedLifecycleClient hands out one scripted stream per WatchLifecycle call.
type scriptedLifecycleClient struct {
	agentv1.AgentEnrollmentServiceClient
	mu      sync.Mutex
	streams []*scriptedStream
	opened  int
}

func (c *scriptedLifecycleClient) WatchLifecycle(context.Context, *agentv1.WatchLifecycleRequest, ...grpc.CallOption) (agentv1.AgentEnrollmentService_WatchLifecycleClient, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.opened++
	if len(c.streams) == 0 {
		return nil, status.Error(codes.Unavailable, "no more scripted streams")
	}
	next := c.streams[0]
	c.streams = c.streams[1:]
	return next, nil
}

func (c *scriptedLifecycleClient) openedStreams() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.opened
}

func TestKeepLifecycleReopensOnlyTheControlStream(t *testing.T) {
	current := identity{ClusterID: "rc-a", IdentityRevision: 2, LifecycleGeneration: 3}
	answer := &agentv1.WatchLifecycleResponse{ClusterId: "rc-a", IdentityRevision: 2, LifecycleGeneration: 3}
	client := &scriptedLifecycleClient{streams: []*scriptedStream{
		// The replica holding the stream goes away during a rollout.
		{responses: []*agentv1.WatchLifecycleResponse{answer}, end: status.Error(codes.Unavailable, "transport is closing")},
		// The next replica is not ready yet, then this instance's own stream is replaced.
		{end: status.Error(codes.Unavailable, "agent lifecycle reconciliation is not ready")},
		{responses: []*agentv1.WatchLifecycleResponse{answer}, end: status.Error(codes.Aborted, "agent lifecycle session was replaced")},
		// The gateway revokes the identity: serving it ends.
		{responses: []*agentv1.WatchLifecycleResponse{answer}, end: status.Error(codes.FailedPrecondition, "agent lifecycle epoch changed")},
	}}
	r := &runtime{
		cfg:        agentconfig.AgentRuntimeConfig{RetryInitialDelay: time.Millisecond, RetryMaxDelay: 4 * time.Millisecond},
		instanceID: "instance-1", logger: discardLogger(t),
	}
	ready := make(chan struct{}, 1)
	result := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		r.keepLifecycle(context.Background(), &gatewayClient{client: client}, current, ready, result)
		close(done)
	}()
	select {
	case err := <-result:
		if status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("serving ended with %v, want the revocation", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a revoked identity kept being served")
	}
	<-done
	if opened := client.openedStreams(); opened != 4 {
		t.Fatalf("opened %d control streams, want one per scripted end", opened)
	}
	select {
	case <-ready:
	default:
		t.Fatal("the first answer did not report the stream ready")
	}
	select {
	case <-ready:
		t.Fatal("ready fired again on a reopened stream")
	default:
	}
}

func TestLifecycleEndsServing(t *testing.T) {
	ends := []error{
		status.Error(codes.Unauthenticated, "agent certificate is not current"),
		status.Error(codes.FailedPrecondition, "agent CA key changed; explicit recovery is required"),
		status.Error(codes.NotFound, "registration was not found"),
		status.Error(codes.InvalidArgument, "request is required"),
		errLifecycleIdentityChanged,
		status.Error(codes.Unavailable, "connection error: desc = \"transport: authentication handshake failed: remote error: tls: bad certificate\""),
	}
	for _, err := range ends {
		if !lifecycleEndsServing(err) {
			t.Errorf("%v reopened the stream; serving this identity must end", err)
		}
	}
	reopens := []error{
		status.Error(codes.Unavailable, "transport is closing"),
		status.Error(codes.Aborted, "agent lifecycle session was replaced"),
		status.Error(codes.ResourceExhausted, "agent lifecycle session limit reached"),
		status.Error(codes.Internal, "agent enrollment failed"),
		errors.New("EOF"),
	}
	for _, err := range reopens {
		if lifecycleEndsServing(err) {
			t.Errorf("%v ended serving; only the control stream should reopen", err)
		}
	}
}
