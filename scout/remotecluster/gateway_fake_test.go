// gateway_fake_test.go is an in-process tunnel gateway for the dialer tests:
// AgentTunnelDialService over bufconn, one listener per fake replica address,
// each Dial answered by the test's behavior.
package remotecluster

import (
	"context"
	"net"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
)

// dialBehavior answers one Dial stream whose Open was already read.
type dialBehavior func(stream controlv1.AgentTunnelDialService_DialServer, open *controlv1.AgentTunnelOpen) error

type fakeGatewayService struct {
	controlv1.UnimplementedAgentTunnelDialServiceServer
	behavior dialBehavior
}

func (s *fakeGatewayService) Dial(stream controlv1.AgentTunnelDialService_DialServer) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	return s.behavior(stream, first.GetOpen())
}

// fakeGateways serves fake replicas by address.
type fakeGateways struct {
	t         *testing.T
	mu        sync.Mutex
	listeners map[string]*bufconn.Listener
	dialed    map[string]int
}

func newFakeGateways(t *testing.T) *fakeGateways {
	return &fakeGateways{t: t, listeners: map[string]*bufconn.Listener{}, dialed: map[string]int{}}
}

// serve starts a replica at address answering with behavior.
func (f *fakeGateways) serve(address string, behavior dialBehavior) {
	f.t.Helper()
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer(tunnelwire.ServerOptions(1<<20, 1024)...)
	controlv1.RegisterAgentTunnelDialServiceServer(server, &fakeGatewayService{behavior: behavior})
	go func() { _ = server.Serve(listener) }()
	f.t.Cleanup(server.Stop)
	f.mu.Lock()
	f.listeners[address] = listener
	f.mu.Unlock()
}

// connections counts the gRPC connections made to address.
func (f *fakeGateways) connections(address string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dialed[address]
}

// install makes resolver connect to the fake replicas.
func (f *fakeGateways) install(resolver *GatewayDialerResolver) {
	resolver.newConn = func(address string) (*grpc.ClientConn, error) {
		f.mu.Lock()
		listener := f.listeners[address]
		f.dialed[address]++
		f.mu.Unlock()
		dialer := func(ctx context.Context, _ string) (net.Conn, error) {
			if listener == nil {
				return nil, net.ErrClosed
			}
			return listener.DialContext(ctx)
		}
		options := append([]grpc.DialOption{
			grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(dialer),
		}, tunnelwire.DialOptions(1<<20, tunnelwire.ClientKeepaliveTime, tunnelwire.ClientKeepaliveTimeout)...)
		return grpc.NewClient("passthrough:///"+address, options...)
	}
}

// openAndEcho opens the dial and echoes data back until Scout closes its side.
func openAndEcho(stream controlv1.AgentTunnelDialService_DialServer, _ *controlv1.AgentTunnelOpen) error {
	if err := stream.Send(&controlv1.DialResponse{Frame: &controlv1.DialResponse_Opened{Opened: &controlv1.AgentTunnelOpened{}}}); err != nil {
		return err
	}
	for {
		request, err := stream.Recv()
		if err != nil {
			return nil
		}
		switch frame := request.GetFrame().(type) {
		case *controlv1.DialRequest_Data:
			if err := stream.Send(&controlv1.DialResponse{Frame: &controlv1.DialResponse_Data{Data: frame.Data}}); err != nil {
				return err
			}
		case *controlv1.DialRequest_CloseWrite:
			return stream.Send(&controlv1.DialResponse{Frame: &controlv1.DialResponse_CloseWrite{CloseWrite: true}})
		}
	}
}

// answerThenWait sends the response headers and waits for the stream to end:
// a gateway whose agent never answers.
func answerThenWait(stream controlv1.AgentTunnelDialService_DialServer, _ *controlv1.AgentTunnelOpen) error {
	if err := stream.SendHeader(metadata.MD{}); err != nil {
		return err
	}
	<-stream.Context().Done()
	return stream.Context().Err()
}

// silent never answers: a gateway that took the connection and hangs.
func silent(stream controlv1.AgentTunnelDialService_DialServer, _ *controlv1.AgentTunnelOpen) error {
	<-stream.Context().Done()
	return stream.Context().Err()
}

// refuse answers with headers, then the reason.
func refuse(err error) dialBehavior {
	return func(stream controlv1.AgentTunnelDialService_DialServer, _ *controlv1.AgentTunnelOpen) error {
		if headerErr := stream.SendHeader(metadata.MD{}); headerErr != nil {
			return headerErr
		}
		return err
	}
}
