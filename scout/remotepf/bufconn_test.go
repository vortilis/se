// bufconn_test.go verifies blocked gRPC transport teardown.
package remotepf

import (
	"context"
	"net"
	"testing"
	"time"

	"go.uber.org/goleak"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	scoutv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
)

type bufconnAttachmentServer struct {
	scoutv1.UnimplementedSessionServiceServer
	attachment *Attachment
	done       chan struct{}
}

func (s *bufconnAttachmentServer) AttachPortForward(stream scoutv1.SessionService_AttachPortForwardServer) error {
	defer close(s.done)
	return s.attachment.Serve(stream)
}

func TestRemoteAttachment_BufconnBlockedIOShutdown(t *testing.T) {
	baseline := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, baseline)

	cfg := pfconfig.Default().DataPlane
	cfg.WriterQueueCapacity = 4
	cfg.HandshakeTimeout = time.Second
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	attachment := newAttachment(ctx, newFakeTarget("pf-bufconn"), cfg, func(context.Context) error { return nil })
	service := &bufconnAttachmentServer{attachment: attachment, done: make(chan struct{})}

	listener := bufconn.Listen(64 * 1024)
	grpcServer := grpc.NewServer()
	scoutv1.RegisterSessionServiceServer(grpcServer, service)
	serveDone := make(chan struct{})
	go func() {
		_ = grpcServer.Serve(listener)
		close(serveDone)
	}()
	dialer := func(context.Context, string) (net.Conn, error) { return listener.Dial() }
	connection, err := grpc.NewClient("passthrough:///bufconn", grpc.WithContextDialer(dialer), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	clientCtx, clientCancel := context.WithCancel(context.Background())
	stream, err := scoutv1.NewSessionServiceClient(connection).AttachPortForward(clientCtx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(clientHello()); err != nil {
		t.Fatal(err)
	}
	if hello, err := stream.Recv(); err != nil || hello.GetServerHello() == nil {
		t.Fatalf("ServerHello = %#v, err = %v", hello, err)
	}

	// Stop consuming responses. Enough full-size frames exhaust stream flow
	// control and leave the sole writer in Send while the sole receiver is in
	// Recv. Finalization must still let the RPC handler return first.
	floodDone := make(chan struct{})
	go func() {
		defer close(floodDone)
		payload := make([]byte, cfg.MaxFrameBytes)
		for id := uint64(1); id < 4096; id++ {
			select {
			case attachment.writerQueue <- remoteOutbound{message: dataFrame(id, payload)}:
			case <-attachment.ctx.Done():
				return
			}
		}
	}()
	waitPFCondition(t, func() bool { return len(attachment.writerQueue) == cap(attachment.writerQueue) })
	attachment.stop(session.FinalizeReasonShutdown)
	select {
	case <-service.done:
	case <-time.After(time.Second):
		t.Fatal("RPC handler waited for blocked base Send/Recv")
	}

	clientCancel()
	_ = connection.Close()
	grpcServer.Stop()
	_ = listener.Close()
	select {
	case <-serveDone:
	case <-time.After(time.Second):
		t.Fatal("bufconn gRPC server did not stop")
	}
	attachment.waitTransport()
	select {
	case <-floodDone:
	case <-time.After(time.Second):
		t.Fatal("bounded writer producer did not stop")
	}
}
