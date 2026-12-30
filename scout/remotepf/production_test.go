// production_test.go exercises the multiplexer's HALF_CLOSE (FIN) handling:
// once over a test stream, once end to end over a real session and a real
// SPDY port-forward peer.
package remotepf

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/portforward"
	"k8s.io/streaming/pkg/httpstream"
	streamspdy "k8s.io/streaming/pkg/httpstream/spdy"
	scoutv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
)

type countingHalfCloseStream struct {
	*testHTTPStream
	closeCalls atomic.Int32
}

func (s *countingHalfCloseStream) Close() error {
	s.closeCalls.Add(1)
	return s.testHTTPStream.Close()
}

func TestRemoteAttachment_DuplicateHalfCloseSendsOneFINThenErrors(t *testing.T) {
	cfg := pfconfig.Default().DataPlane
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	attachment := newAttachment(ctx, newFakeTarget("duplicate-fin"), cfg, func(context.Context) error { return nil })
	data := &countingHalfCloseStream{testHTTPStream: newTestHTTPStream(0)}
	connection := attachment.newConnection(1)
	connection.started = true
	connection.tunnel = newTestTunnel(data)
	attachment.connections[1] = connection
	attachment.connectionWG.Add(1)
	go attachment.writeTunnel(connection, connection.tunnel)

	if err := attachment.halfClose(1); err != nil {
		t.Fatal(err)
	}
	waitPFCondition(t, func() bool {
		connection.mu.Lock()
		defer connection.mu.Unlock()
		return connection.helperHalfApplied
	})
	if err := attachment.halfClose(1); err != nil {
		t.Fatal(err)
	}
	waitPFCondition(t, func() bool { return attachment.connection(1) == nil })
	if got := data.closeCalls.Load(); got != 1 {
		t.Fatalf("target FIN count = %d, want 1", got)
	}
	select {
	case outbound := <-attachment.controlQueue:
		frame := outbound.message.GetFrame()
		if frame == nil || frame.GetError() == nil || frame.GetError().GetCode() != scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_PROTOCOL {
			t.Fatalf("duplicate HALF_CLOSE response = %#v, want protocol error", outbound.message)
		}
	case <-time.After(time.Second):
		t.Fatal("duplicate HALF_CLOSE did not report protocol error")
	}
	if !attachment.waitOwned(time.Second) {
		t.Fatal("duplicate HALF_CLOSE writer did not stop")
	}
}

func TestRemoteAttachment_ProductionHalfCloseSendsFINAndPreservesSibling(t *testing.T) {
	baseline := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, baseline)

	requestAfterEOF := make(chan []byte, 1)
	server := httptest.NewServer(spdyPortForwardHandler(t, func(stream httpstream.Stream) {
		switch stream.Headers().Get(corev1.PortForwardRequestIDHeader) {
		case "1":
			request, err := io.ReadAll(stream)
			if err != nil {
				requestAfterEOF <- nil
				return
			}
			requestAfterEOF <- request
			_, _ = stream.Write([]byte("response-after-eof"))
			_ = stream.Close()
		case "2":
			buffer := make([]byte, 64)
			for {
				n, err := stream.Read(buffer)
				if n > 0 {
					_, _ = stream.Write(append([]byte("sibling:"), buffer[:n]...))
				}
				if err != nil {
					return
				}
			}
		}
	}))
	defer server.Close()

	pfs, err := session.NewPortForwardSession(context.Background(), &session.PortForwardConfig{
		ClusterName: "c", Namespace: "default", PodName: "pod", PodPort: 80, Mode: session.ModeRemote,
		Protocol:  scoutv1.PortForwardProtocol_PORTFORWARD_PROTOCOL_SPDY,
		Clientset: fake.NewClientset(), RestConfig: &rest.Config{Host: server.URL}, Logger: testLogger(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := pfconfig.Default().DataPlane
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	attachment := newAttachment(ctx, sessionTarget{pfs}, cfg, func(context.Context) error { return nil })
	stream := newTestPFStream()
	serveDone := make(chan error, 1)
	go func() { serveDone <- attachment.Serve(stream) }()
	stream.recv <- clientHello()
	if message := waitPFMessage(t, stream.sent); message.GetServerHello() == nil {
		t.Fatalf("first response = %#v, want ServerHello", message)
	}
	stream.recv <- openFrame(1, []byte("fin"))
	stream.recv <- openFrame(2, []byte("sibling"))
	waitForAcceptedConnections(t, stream, 1, 2)

	stream.recv <- dataFrame(1, []byte("request-body"))
	stream.recv <- halfCloseFrame(1)
	stream.recv <- dataFrame(2, []byte("still-live"))

	select {
	case got := <-requestAfterEOF:
		if !bytes.Equal(got, []byte("request-body")) {
			t.Fatalf("target request = %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("target did not observe FIN after queued DATA")
	}
	responses := map[uint64]string{}
	deadline := time.After(2 * time.Second)
	for len(responses) < 2 {
		select {
		case message := <-stream.sent:
			if frame := message.GetFrame(); frame != nil && frame.GetData() != nil {
				responses[frame.GetConnectionId()] += string(frame.GetData().GetData())
			}
		case <-deadline:
			t.Fatalf("responses after FIN = %#v", responses)
		}
	}
	if responses[1] != "response-after-eof" || responses[2] != "sibling:still-live" {
		t.Fatalf("responses after FIN = %#v", responses)
	}
	waitPFCondition(t, func() bool { return attachment.connection(1) == nil })
	if attachment.connection(2) == nil {
		t.Fatal("independent sibling was closed with FIN-completed connection")
	}
	stream.recv <- dataFrame(2, []byte("after-sibling-end"))
	for {
		message := waitPFMessage(t, stream.sent)
		frame := message.GetFrame()
		if frame != nil && frame.GetConnectionId() == 2 && frame.GetData() != nil {
			if got := string(frame.GetData().GetData()); got != "sibling:after-sibling-end" {
				t.Fatalf("sibling response after the other connection ended = %q", got)
			}
			break
		}
	}

	attachment.stop(session.FinalizeReasonUserClose)
	stream.cancel()
	select {
	case <-serveDone:
	case <-time.After(2 * time.Second):
		t.Fatal("attachment did not stop")
	}
	if !attachment.waitOwned(2 * time.Second) {
		t.Fatal("production tunnel workers did not drain after the port forward ended")
	}
}

// spdyPortForwardHandler is a Kubernetes-like SPDY port-forward endpoint that
// hands each data stream to onData.
func spdyPortForwardHandler(t *testing.T, onData func(httpstream.Stream)) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		handler := func(stream httpstream.Stream, _ <-chan struct{}) error {
			if stream.Headers().Get(corev1.StreamType) == corev1.StreamTypeData {
				go onData(stream)
			}
			return nil
		}
		if _, err := httpstream.Handshake(request, writer, []string{portforward.PortForwardProtocolV1Name}); err != nil {
			t.Errorf("SPDY handshake: %v", err)
			return
		}
		connection := streamspdy.NewResponseUpgrader().UpgradeResponse(writer, request, handler)
		if connection == nil {
			t.Error("SPDY response upgrade returned nil")
			return
		}
		<-connection.CloseChan()
	})
}

func waitForAcceptedConnections(t *testing.T, stream *testPFStream, ids ...uint64) {
	t.Helper()
	pending := make(map[uint64]struct{}, len(ids))
	for _, id := range ids {
		pending[id] = struct{}{}
	}
	deadline := time.After(2 * time.Second)
	for len(pending) > 0 {
		select {
		case message := <-stream.sent:
			if frame := message.GetFrame(); frame != nil && frame.GetOpen() != nil {
				delete(pending, frame.GetConnectionId())
			}
		case <-deadline:
			t.Fatalf("OPEN acknowledgments still pending: %v", pending)
		}
	}
}

func halfCloseFrame(id uint64) *scoutv1.PortForwardData {
	return &scoutv1.PortForwardData{DataType: &scoutv1.PortForwardData_Frame{Frame: &scoutv1.PortForwardFrame{
		ConnectionId: id,
		FrameType:    &scoutv1.PortForwardFrame_HalfClose{HalfClose: &scoutv1.PortForwardHalfClose{}},
	}}}
}
