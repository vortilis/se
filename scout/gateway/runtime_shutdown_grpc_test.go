// runtime_shutdown_grpc_test.go checks over real gRPC what the staged stop
// (runtime.go, stopListeners) promises a Scout whose stream the drain window
// ended: the stream's own status, not a transport cut under it.
package gateway

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

const stoppedMessage = "the gateway replica stopped"

// endingDialService opens a Dial stream and holds it until end is closed —
// the window's end, when the gateway closes its connections — then ends it
// with a status.
type endingDialService struct {
	controlv1.UnimplementedAgentTunnelDialServiceServer
	opened     chan struct{}
	end        chan struct{}
	openedOnce sync.Once
}

func (s *endingDialService) Dial(stream controlv1.AgentTunnelDialService_DialServer) error {
	if _, err := stream.Recv(); err != nil {
		return err
	}
	if err := stream.Send(&controlv1.DialResponse{Frame: &controlv1.DialResponse_Opened{Opened: &controlv1.AgentTunnelOpened{}}}); err != nil {
		return err
	}
	s.openedOnce.Do(func() { close(s.opened) })
	<-s.end
	return status.Error(codes.Unavailable, stoppedMessage)
}

func TestStagedStop_StreamEndedByTheWindowReachesScoutWithItsStatus(t *testing.T) {
	server := grpc.NewServer()
	service := &endingDialService{opened: make(chan struct{}), end: make(chan struct{})}
	controlv1.RegisterAgentTunnelDialServiceServer(server, service)
	var address string
	listener, err := serveGRPC("scout", server, func() (net.Listener, error) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err == nil {
			address = l.Addr().String()
		}
		return l, err
	})
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = listener.serve()
	}()
	defer func() {
		listener.stop()
		<-served
	}()

	conn, err := grpc.NewClient("passthrough:///"+address, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := controlv1.NewAgentTunnelDialServiceClient(conn).Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&controlv1.DialRequest{Frame: &controlv1.DialRequest_Open{Open: &controlv1.AgentTunnelOpen{ClusterId: "rc-test"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatalf("open: %v", err)
	}
	<-service.opened

	// The drain: the listener stops gracefully in the background; the
	// window's end closes the connections, then the staged stop finishes.
	scoutStopped := background(listener.graceful)
	close(service.end)
	awaitWithin(5*time.Second, listener.stop, scoutStopped)

	_, err = stream.Recv()
	if got := status.Convert(err); got.Code() != codes.Unavailable || got.Message() != stoppedMessage {
		t.Fatalf("the stream ended with %v; want its own status %q, not a cut transport", err, stoppedMessage)
	}
}
