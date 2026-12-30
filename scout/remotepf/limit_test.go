// limit_test.go verifies the per-session connection bound.
package remotepf

import (
	"context"
	"testing"
	"time"

	scoutv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
)

func TestRemoteAttachment_ConnectionLimitRejectsOnlyNewOpen(t *testing.T) {
	cfg := pfconfig.Default().DataPlane
	cfg.MaxConnectionsPerSession = 1
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pfs := newFakeTarget("pf-connection-limit")
	pfs.open = func(openCtx context.Context, _ uint64) (tunnelConn, error) {
		<-openCtx.Done()
		return nil, openCtx.Err()
	}
	attachment := newAttachment(ctx, pfs, cfg, func(context.Context) error { return nil })
	stream := newTestPFStream()
	done := make(chan error, 1)
	go func() { done <- attachment.Serve(stream) }()
	stream.recv <- clientHello()
	_ = waitPFMessage(t, stream.sent)

	stream.recv <- openFrame(1, []byte("first"))
	waitPFCondition(t, func() bool { return attachment.connection(1) != nil })
	stream.recv <- openFrame(2, []byte("second"))
	for {
		message := waitPFMessage(t, stream.sent)
		if frame := message.GetFrame(); frame != nil && frame.GetConnectionId() == 2 && frame.GetError() != nil {
			if frame.GetError().GetCode() != scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_BACKPRESSURE {
				t.Fatalf("connection limit error code = %s, want BACKPRESSURE", frame.GetError().GetCode())
			}
			break
		}
	}
	if attachment.connection(1) == nil || attachment.connection(2) != nil {
		t.Fatal("capacity rejection changed the established connection")
	}

	attachment.stop(session.FinalizeReasonUserClose)
	stream.cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Serve did not return after capacity rejection")
	}
}
