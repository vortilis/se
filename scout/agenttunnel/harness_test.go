// harness_test.go gives the gateway tests a scripted agent and Scout's side
// of a dial, on top of an agenttunneltest hub (one replica on loopback).
package agenttunnel_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"vortilis.com/vorpilot/internal/enterprise/agenttunnel/agenttunneltest"
	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
)

type harness struct {
	*agenttunneltest.Hub
	t         *testing.T
	agentCert agenttunneltest.Issued
}

func newHarness(t *testing.T, options ...agenttunneltest.Option) *harness {
	t.Helper()
	hub := agenttunneltest.NewHub(t, options...)
	return &harness{Hub: hub, t: t, agentCert: hub.IssueAgent(time.Now().Add(-time.Minute), time.Now().Add(time.Hour))}
}

// clientTLS trusts the gateway and shows cert; the zero cert shows none.
func (h *harness) clientTLS(cert agenttunneltest.Issued) credentials.TransportCredentials {
	h.t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(h.GatewayCA.Cert)
	config := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: agenttunneltest.ServerName}
	if cert.Cert != nil {
		certificate, err := tls.X509KeyPair(cert.CertPEM, cert.KeyPEM)
		if err != nil {
			h.t.Fatal(err)
		}
		config.Certificates = []tls.Certificate{certificate}
	}
	return credentials.NewTLS(config)
}

// scriptedAgent is an agent connection driven by the test.
type scriptedAgent struct {
	t       *testing.T
	conn    *grpc.ClientConn
	client  agentv1.AgentTunnelServiceClient
	control agentv1.AgentTunnelService_ControlClient
	welcome *agentv1.TunnelWelcome
	cancel  context.CancelFunc
}

// dialAgent connects a scripted agent with cert and says Hello; the error is
// the Control stream's first answer, if it was a refusal.
func (h *harness) dialAgent(cert agenttunneltest.Issued, instance string, held ...string) (*scriptedAgent, error) {
	h.t.Helper()
	return h.dialAgentHello(cert, &agentv1.TunnelHello{InstanceId: instance, ProtocolVersion: tunnelwire.ProtocolVersion, HeldReplicas: held})
}

// dialAgentHello is dialAgent with the Hello given as is.
func (h *harness) dialAgentHello(cert agenttunneltest.Issued, hello *agentv1.TunnelHello) (*scriptedAgent, error) {
	h.t.Helper()
	conn, err := grpc.NewClient(h.AgentAddr, append([]grpc.DialOption{grpc.WithTransportCredentials(h.clientTLS(cert))},
		tunnelwire.DialOptions(tunnelwire.AgentStreamWindow, tunnelwire.ClientKeepaliveTime, tunnelwire.ClientKeepaliveTimeout)...)...)
	if err != nil {
		h.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	agent := &scriptedAgent{t: h.t, conn: conn, client: agentv1.NewAgentTunnelServiceClient(conn), cancel: cancel}
	h.t.Cleanup(agent.close)
	if agent.control, err = agent.client.Control(ctx); err != nil {
		return agent, err
	}
	if err := agent.control.Send(&agentv1.ControlRequest{Message: &agentv1.ControlRequest_Hello{Hello: hello}}); err != nil {
		return agent, err
	}
	first, err := agent.control.Recv()
	if err != nil {
		return agent, err
	}
	agent.welcome = first.GetWelcome()
	return agent, nil
}

func (a *scriptedAgent) close() {
	a.cancel()
	_ = a.conn.Close()
}

// nextDial waits for the gateway's next dial.
func (a *scriptedAgent) nextDial() *agentv1.TunnelDial {
	a.t.Helper()
	for {
		message, err := a.control.Recv()
		if err != nil {
			a.t.Fatalf("control stream ended: %v", err)
		}
		if dial := message.GetDial(); dial != nil {
			return dial
		}
	}
}

func (a *scriptedAgent) ack(dial *agentv1.TunnelDial) {
	a.t.Helper()
	if err := a.control.Send(&agentv1.ControlRequest{Message: &agentv1.ControlRequest_DialAck{DialAck: &agentv1.TunnelDialAck{DialId: dial.GetDialId()}}}); err != nil {
		a.t.Fatal(err)
	}
}

// fail answers a dial with DialFailed.
func (a *scriptedAgent) fail(dial *agentv1.TunnelDial, reason agentv1.TunnelDialFailureReason) {
	a.t.Helper()
	if err := a.control.Send(&agentv1.ControlRequest{Message: &agentv1.ControlRequest_DialFailed{DialFailed: &agentv1.TunnelDialFailed{
		DialId: dial.GetDialId(), Reason: reason, Message: "scripted",
	}}}); err != nil {
		a.t.Fatal(err)
	}
}

func (a *scriptedAgent) retire(reason agentv1.TunnelRetiringReason) {
	a.t.Helper()
	if err := a.control.Send(&agentv1.ControlRequest{Message: &agentv1.ControlRequest_Retiring{Retiring: &agentv1.TunnelRetiring{Reason: reason}}}); err != nil {
		a.t.Fatal(err)
	}
}

// openData answers a dial with a Data stream.
func (a *scriptedAgent) openData(dialID string) agentv1.AgentTunnelService_DataClient {
	a.t.Helper()
	ctx := metadata.AppendToOutgoingContext(context.Background(), tunnelwire.DialIDMetadataKey, dialID)
	stream, err := a.client.Data(ctx)
	if err != nil {
		a.t.Fatal(err)
	}
	return stream
}

// dialStream is an opened Scout Dial stream.
type dialStream struct {
	stream controlv1.AgentTunnelDialService_DialClient
}

// scoutDial opens one Dial stream as Scout does; a refusal comes back as the
// stream's status.
func (h *harness) scoutDial(ctx context.Context, timeout time.Duration) (dialStream, error) {
	h.t.Helper()
	return h.scoutDialAs(ctx, h.ScoutCert, timeout)
}

// scoutDialAs is scoutDial by a client that shows cert.
func (h *harness) scoutDialAs(ctx context.Context, cert agenttunneltest.Issued, timeout time.Duration) (dialStream, error) {
	h.t.Helper()
	conn, err := grpc.NewClient(h.ScoutAddr, append([]grpc.DialOption{grpc.WithTransportCredentials(h.clientTLS(cert))},
		tunnelwire.DialOptions(1<<20, tunnelwire.ClientKeepaliveTime, tunnelwire.ClientKeepaliveTimeout)...)...)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = conn.Close() })
	stream, err := controlv1.NewAgentTunnelDialServiceClient(conn).Dial(ctx)
	if err != nil {
		return dialStream{}, err
	}
	if err := stream.Send(&controlv1.DialRequest{Frame: &controlv1.DialRequest_Open{Open: &controlv1.AgentTunnelOpen{
		ClusterId: agenttunneltest.ClusterID, OpenTimeoutMs: uint32(timeout / time.Millisecond), //nolint:gosec // a test timeout
	}}}); err != nil {
		return dialStream{}, err
	}
	first, err := stream.Recv()
	if err != nil {
		return dialStream{}, err
	}
	if first.GetOpened() == nil {
		return dialStream{}, errors.New("the first answer is not opened")
	}
	return dialStream{stream: stream}, nil
}

func (d dialStream) send(data []byte) error {
	return d.stream.Send(&controlv1.DialRequest{Frame: &controlv1.DialRequest_Data{Data: data}})
}

func (d dialStream) closeWrite() error {
	return d.stream.Send(&controlv1.DialRequest{Frame: &controlv1.DialRequest_CloseWrite{CloseWrite: true}})
}

func (d dialStream) recv() ([]byte, bool, error) {
	response, err := d.stream.Recv()
	if err != nil {
		return nil, false, err
	}
	return response.GetData(), response.GetCloseWrite(), nil
}

func dataRecv(stream agentv1.AgentTunnelService_DataClient) func() ([]byte, bool, error) {
	return func() ([]byte, bool, error) {
		response, err := stream.Recv()
		if err != nil {
			return nil, false, err
		}
		return response.GetData(), response.GetCloseWrite(), nil
	}
}

// readFrames reads data frames until close_write or the stream's end.
func readFrames(recv func() ([]byte, bool, error)) ([]byte, error) {
	var collected []byte
	for {
		data, closeWrite, err := recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return collected, nil
			}
			return collected, err
		}
		if closeWrite {
			return collected, nil
		}
		collected = append(collected, data...)
	}
}
