// denied_reason_test.go pins that a helper hears why its port forward ended when
// the policy denies it, over a real gRPC stream: the handler returns at once in
// that case, and gRPC would end the stream before the reason went out.
package remoteportforward

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/enterprise/pftoken"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
)

// attachOverGRPC starts a port forward and attaches a helper to it; the policy
// answers a new connection with opening (nil: allowed).
func attachOverGRPC(t *testing.T, opening error) (*testDeps, string, pbv1.SessionService_AttachPortForwardClient) {
	t.Helper()
	tokens, err := pftoken.NewTokenManager()
	if err != nil {
		t.Fatal(err)
	}
	cache := &fakePolicyCache{CheckNewFunc: func(_ context.Context, check remotepf.NewOperationCheck) error {
		if check.Operation == remotepf.NewOperationOpen {
			return opening
		}
		return nil
	}}
	deps := newTestDeps(t, testOptions{
		tokens: tokens, role: pfconfig.Role, runtime: authorityRuntime(),
		authority: &fakePortForwardAuthority{TouchFunc: allowTouch}, cache: cache,
	})
	pfs := newRemoteSession(t, session.ModeRemote)
	registration := deps.svc.registration(context.Background(), "alice@example.test", admitted("epoch", "lease", 1), nil, remotepf.Request{})
	token, _, err := deps.svc.start(context.Background(), pfs, registration)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	pbv1.RegisterSessionServiceServer(server, deps.core)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	stream, err := pbv1.NewSessionServiceClient(conn).AttachPortForward(metadata.AppendToOutgoingContext(ctx, "authorization", token))
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&pbv1.PortForwardData{DataType: &pbv1.PortForwardData_ClientHello{ClientHello: &pbv1.PortForwardClientHello{
		ProtocolVersion: pbv1.PortForwardWireProtocol_PORT_FORWARD_WIRE_PROTOCOL_V2, ConnectionWindowBytes: 1 << 20,
	}}}); err != nil {
		t.Fatal(err)
	}
	if hello, err := stream.Recv(); err != nil || hello.GetServerHello() == nil {
		t.Fatalf("server hello = %v, %v", hello, err)
	}
	return deps, pfs.ID(), stream
}

// requireReason reads the stream up to the reason it ends with.
func requireReason(t *testing.T, stream pbv1.SessionService_AttachPortForwardClient, code pbv1.PortForwardTerminalErrorCode, text string) {
	t.Helper()
	for {
		message, err := stream.Recv()
		if err != nil {
			t.Fatalf("the stream ended without a reason: %v", err)
		}
		if terminal := message.GetTerminalError(); terminal != nil {
			if terminal.GetCode() != code || !strings.Contains(terminal.GetMessage(), text) {
				t.Fatalf("reason = %s %q, want %s with %q", terminal.GetCode(), terminal.GetMessage(), code, text)
			}
			return
		}
	}
}

// openConnection asks for connection 1, as the helper does for a client.
func openConnection(t *testing.T, stream pbv1.SessionService_AttachPortForwardClient) {
	t.Helper()
	if err := stream.Send(&pbv1.PortForwardData{DataType: &pbv1.PortForwardData_Frame{Frame: &pbv1.PortForwardFrame{
		ConnectionId: 1, FrameType: &pbv1.PortForwardFrame_Open{Open: &pbv1.PortForwardOpen{
			State: pbv1.PortForwardOpenState_PORT_FORWARD_OPEN_STATE_REQUEST, Nonce: []byte("n"),
		}},
	}}}); err != nil {
		t.Fatal(err)
	}
}

// Many rounds: without the wait in Serve only some of them lose the reason.
func TestAttach_AHelperHearsWhyItsPortForwardEnded(t *testing.T) {
	const (
		rounds = 25
		denied = pbv1.PortForwardTerminalErrorCode_PORT_FORWARD_TERMINAL_ERROR_CODE_POLICY_DENIED
		closed = pbv1.PortForwardTerminalErrorCode_PORT_FORWARD_TERMINAL_ERROR_CODE_SESSION_CLOSED
	)
	t.Run("the authority denies the session", func(t *testing.T) {
		for range rounds {
			deps, id, stream := attachOverGRPC(t, nil)
			go deps.manager.Finalize(id, remotepf.FinalizeReasonAuthorityDeny)
			requireReason(t, stream, denied, "denied")
		}
	})
	t.Run("the authority is lost", func(t *testing.T) {
		for range rounds {
			deps, id, stream := attachOverGRPC(t, nil)
			go deps.manager.Finalize(id, remotepf.FinalizeReasonAuthorityLost)
			requireReason(t, stream, closed, "became unavailable")
		}
	})
	t.Run("the policy denies a new connection", func(t *testing.T) {
		for range rounds {
			deps, id, stream := attachOverGRPC(t, remotepf.ErrPolicyDenied)
			openConnection(t, stream)
			requireReason(t, stream, denied, "denied")
			if deps.manager.IsRemote(id) {
				t.Fatal("the denied connection left the port forward open")
			}
		}
	})
}
