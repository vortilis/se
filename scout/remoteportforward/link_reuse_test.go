// link_reuse_test.go pins what a second presentation of a session's single-use
// link does, over real gRPC: the session ends for both holders,
// and the attached helper is told why.
package remoteportforward

import (
	"context"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/pftoken"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
)

func TestAttachPortForward_ALinkPresentedTwiceEndsTheSession(t *testing.T) {
	tokens, err := pftoken.NewTokenManager()
	if err != nil {
		t.Fatal(err)
	}
	deps := newTestDeps(t, testOptions{tokens: tokens})
	pfs := newRemoteSession(t, session.ModeRemote)
	token, _, err := deps.svc.start(context.Background(), pfs,
		deps.svc.registration(context.Background(), "alice@example.test", nil, nil, remotepf.Request{}))
	if err != nil {
		t.Fatal(err)
	}

	listener := bufconn.Listen(64 * 1024)
	server := grpc.NewServer()
	pbv1.RegisterSessionServiceServer(server, deps.core)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	connection, err := grpc.NewClient("passthrough:///bufconn", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	present := func() pbv1.SessionService_AttachPortForwardClient {
		t.Helper()
		stream, err := pbv1.NewSessionServiceClient(connection).AttachPortForward(
			metadata.AppendToOutgoingContext(ctx, "authorization", token))
		if err != nil {
			t.Fatal(err)
		}
		if err := stream.Send(&pbv1.PortForwardData{DataType: &pbv1.PortForwardData_ClientHello{ClientHello: &pbv1.PortForwardClientHello{
			ProtocolVersion: pbv1.PortForwardWireProtocol_PORT_FORWARD_WIRE_PROTOCOL_V2, ConnectionWindowBytes: 1 << 20,
		}}}); err != nil {
			t.Fatal(err)
		}
		return stream
	}

	first := present()
	if hello, err := first.Recv(); err != nil || hello.GetServerHello() == nil {
		t.Fatalf("the first holder: %v, %v; want a ServerHello", hello, err)
	}

	if _, err := present().Recv(); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("the second holder: %v, want FailedPrecondition", err)
	}
	message, err := first.Recv()
	if err != nil {
		t.Fatalf("the first holder was cut without a reason: %v", err)
	}
	terminal := message.GetTerminalError()
	// vorpf compares this text (internal/tunnel, ActiveFailureMessage): a change here
	// leaves its users with a general message.
	if terminal.GetCode() != pbv1.PortForwardTerminalErrorCode_PORT_FORWARD_TERMINAL_ERROR_CODE_SESSION_CLOSED ||
		terminal.GetMessage() != "the link of this port forward was used a second time; create a new port forward" {
		t.Fatalf("the first holder was told %v", message)
	}
	if _, err := first.Recv(); err == nil {
		t.Fatal("the first holder's stream goes on")
	}
	if deps.manager.IsRemote(pfs.ID()) {
		t.Fatal("the session is still there")
	}
	if _, err := present().Recv(); status.Code(err) != codes.NotFound {
		t.Fatalf("a third presentation: %v, want NotFound", err)
	}
}
