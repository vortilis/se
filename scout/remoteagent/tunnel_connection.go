// tunnel_connection.go is one connection of the agent to one tunnel-gateway
// replica: its own gRPC client (a single TCP connection — the dialer refuses a
// second attempt, so gRPC never reconnects it to another replica behind the
// load balancer), its Control stream, and the Data streams of its dials. The
// connection ends when its Control stream ends or its transport leaves READY
// (a GOAWAY).
//
// A DIAL is acknowledged at once (DialAck), before the agent connects to its
// Kubernetes API: the gateway tells a busy API from a dead agent by the ack.
// Then the agent connects within the dial's opening budget and opens a Data
// stream, or answers DialFailed. The Data stream and the API connection are
// joined both ways; close_write from the gateway half-closes the API
// connection, and the API's EOF is sent as close_write. The gateway ends the
// stream once both sides closed.
package remoteagent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
	"vortilis.com/vorpilot/internal/enterprise/tcpopt"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
	"vortilis.com/vorpilot/internal/version"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// outboxSize bounds the acks and failures queued for the gateway.
const outboxSize = 256

type tunnelConnection struct {
	m           *tunnelManager
	identity    identity
	clientConn  *grpc.ClientConn
	client      agentv1.AgentTunnelServiceClient
	replicaID   string
	connectedAt time.Time
	ctx         context.Context
	cancel      context.CancelCauseFunc
	outbox      chan *agentv1.ControlRequest
	streams     atomic.Int64
	closeOnce   sync.Once

	// Guarded by m.mu.
	announced int  // ready replicas this replica announced last
	retiring  bool // superseded by a newer certificate's connection
	draining  bool // the gateway replica is stopping
	shutdown  bool // this agent is stopping
}

// usableLocked: counts for coverage. CALLER HOLDS m.mu.
func (c *tunnelConnection) usableLocked() bool {
	return !c.retiring && !c.draining && !c.shutdown && c.ctx.Err() == nil
}

// openConnection connects once to the gateway address and waits for the
// replica's Welcome, within the RPC timeout.
func (m *tunnelManager) openConnection(ctx context.Context, current identity, held []string) (*tunnelConnection, error) {
	tlsConfig, err := m.tunnelTLSConfig(current)
	if err != nil {
		return nil, err
	}
	var dialed atomic.Bool
	dialer := func(dialCtx context.Context, address string) (net.Conn, error) {
		if dialed.Swap(true) {
			return nil, errors.New("one connection per tunnel client")
		}
		// The host name, not one resolved address: net.Dialer tries every
		// address it resolves to (IPv6 and IPv4 alike), so a dead one does
		// not fail the attempt.
		conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", address)
		if err != nil {
			return nil, err
		}
		_ = tcpopt.SetNotSentLowat(conn, tunnelwire.NotSentLowat)
		return conn, nil
	}
	options := append([]grpc.DialOption{
		grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)),
		grpc.WithContextDialer(dialer),
		grpc.WithIdleTimeout(0),
	}, tunnelwire.DialOptions(tunnelwire.AgentStreamWindow, m.cfg.TunnelKeepaliveTime, tunnelwire.ClientKeepaliveTimeout)...)
	// passthrough: gRPC hands the dialer the address as given instead of
	// calling it once per resolved address, which the one-shot dialer would
	// refuse after the first.
	clientConn, err := grpc.NewClient("passthrough:///"+m.cfg.TunnelGatewayAddress, options...)
	if err != nil {
		return nil, fmt.Errorf("create the tunnel client: %w", err)
	}
	connCtx, cancel := context.WithCancelCause(context.Background())
	conn := &tunnelConnection{
		m: m, identity: current, clientConn: clientConn, client: agentv1.NewAgentTunnelServiceClient(clientConn),
		connectedAt: m.now(), ctx: connCtx, cancel: cancel, outbox: make(chan *agentv1.ControlRequest, outboxSize),
	}
	control, welcome, err := conn.handshake(ctx, held)
	if err != nil {
		conn.close(err)
		return nil, err
	}
	conn.replicaID, conn.announced = welcome.GetReplicaId(), int(welcome.GetReadyReplicas())
	conn.startControl(control)
	conn.watchTransport()
	if expiresIn := current.CertificateExpires.Sub(m.now()); expiresIn > 0 {
		expiry := time.AfterFunc(expiresIn, func() { conn.close(errors.New("the connection's certificate expired")) })
		context.AfterFunc(connCtx, func() { expiry.Stop() })
	}
	return conn, nil
}

// handshake opens the Control stream, says Hello and waits for Welcome.
func (c *tunnelConnection) handshake(ctx context.Context, held []string) (agentv1.AgentTunnelService_ControlClient, *agentv1.TunnelWelcome, error) {
	attemptCtx, cancelAttempt := context.WithTimeout(ctx, c.m.cfg.RPCTimeout)
	defer cancelAttempt()
	stopBound := context.AfterFunc(attemptCtx, func() { c.cancel(context.Cause(attemptCtx)) })
	control, err := c.client.Control(c.ctx)
	if err == nil {
		err = control.Send(&agentv1.ControlRequest{Message: &agentv1.ControlRequest_Hello{Hello: &agentv1.TunnelHello{
			InstanceId: c.m.instanceID, ProtocolVersion: tunnelwire.ProtocolVersion,
			AgentVersion: version.Version, HeldReplicas: held,
			// The hub records a changed name, so a renamed agent shows its
			// new name without enrolling again; the start time keeps an old
			// process of a rollout from bringing back the previous name.
			DisplayName: c.m.cfg.DisplayName, StartedAtUnixNano: c.m.startedAt,
		}}})
	}
	var first *agentv1.ControlResponse
	if err == nil {
		first, err = control.Recv()
	}
	if !stopBound() {
		// The bound cut the attempt (the connection is cancelled): gRPC then
		// reports Canceled, whatever held it up — a connection queue full on
		// the gateway, a slow admission. A timeout is said apart so the
		// caller can tell "no answer".
		switch cause := context.Cause(attemptCtx); {
		case errors.Is(cause, context.DeadlineExceeded):
			err = fmt.Errorf("%w: %w", errAttemptTimedOut, cause)
		case err == nil:
			err = cause
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("open the agent tunnel: %w", err)
	}
	welcome := first.GetWelcome()
	if welcome == nil || welcome.GetReplicaId() == "" || welcome.GetProtocolVersion() != tunnelwire.ProtocolVersion {
		return nil, nil, errors.New("the gateway did not welcome the tunnel connection")
	}
	return control, welcome, nil
}

// tunnelTLSConfig presents the identity's certificate and trusts the gateway
// CA as projected now: a renewed CA bundle applies to the next connection
// without a restart, and the open ones keep their session.
func (m *tunnelManager) tunnelTLSConfig(current identity) (*tls.Config, error) {
	certificate, err := tlsIdentity(current)
	if err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(m.cfg.TunnelCAFile)
	if err != nil {
		return nil, fmt.Errorf("read the gateway CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("the gateway CA file contains no certificates")
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: m.cfg.TunnelServerName,
		Certificates: []tls.Certificate{certificate},
	}, nil
}

// startControl runs the Control stream's sender and receiver.
func (c *tunnelConnection) startControl(control agentv1.AgentTunnelService_ControlClient) {
	go func() {
		for {
			select {
			case <-c.ctx.Done():
				return
			case message := <-c.outbox:
				if err := control.Send(message); err != nil {
					c.close(fmt.Errorf("control stream send: %w", err))
					return
				}
			}
		}
	}()
	go func() {
		for {
			message, err := control.Recv()
			if err != nil {
				c.close(err)
				return
			}
			switch body := message.GetMessage().(type) {
			case *agentv1.ControlResponse_Dial:
				c.handleDial(body.Dial)
			case *agentv1.ControlResponse_ReplicaSet:
				c.m.mu.Lock()
				c.announced = int(body.ReplicaSet.GetReadyReplicas())
				c.m.mu.Unlock()
				c.m.signal()
			case *agentv1.ControlResponse_Draining:
				c.m.mu.Lock()
				c.draining = true
				c.m.mu.Unlock()
				c.m.signal()
			}
		}
	}()
}

// watchTransport ends the connection once its transport leaves READY. After
// a GOAWAY the Control stream may live on while no new Data stream can open,
// and the one-shot dialer never reconnects it: without this the gateway would
// keep sending dials that end in a timeout.
func (c *tunnelConnection) watchTransport() {
	go func() {
		state := c.clientConn.GetState()
		for state == connectivity.Ready {
			if !c.clientConn.WaitForStateChange(c.ctx, state) {
				return // the connection ended
			}
			state = c.clientConn.GetState()
		}
		c.close(fmt.Errorf("the transport left the ready state (%s)", state))
	}()
}

// send queues one message for the gateway; a full outbox drops it — the
// gateway then treats the connection as unfit until an ack gets through.
func (c *tunnelConnection) send(message *agentv1.ControlRequest) {
	select {
	case c.outbox <- message:
	default:
	}
}

func (c *tunnelConnection) retire(reason agentv1.TunnelRetiringReason) {
	c.send(&agentv1.ControlRequest{Message: &agentv1.ControlRequest_Retiring{Retiring: &agentv1.TunnelRetiring{Reason: reason}}})
	if c.streams.Load() == 0 && reason == agentv1.TunnelRetiringReason_TUNNEL_RETIRING_REASON_RENEWAL {
		// Give the notice a moment to leave before the transport goes.
		time.AfterFunc(time.Second, func() {
			if c.streams.Load() == 0 {
				c.close(errHandedOver)
			}
		})
	}
}

// close ends the connection and all its streams.
func (c *tunnelConnection) close(cause error) {
	c.closeOnce.Do(func() {
		c.cancel(cause)
		_ = c.clientConn.Close()
		if c.replicaID == "" {
			return // never welcomed: not installed
		}
		c.m.remove(c)
		c.m.logger.TypedWithFields(logpkg.LogTypeSystem, map[string]any{
			"replica_id": c.replicaID, "reason": cause.Error(),
		}).Info("Agent tunnel connection to gateway replica ended")
	})
}

func (c *tunnelConnection) handleDial(dial *agentv1.TunnelDial) {
	c.send(&agentv1.ControlRequest{Message: &agentv1.ControlRequest_DialAck{DialAck: &agentv1.TunnelDialAck{DialId: dial.GetDialId()}}})
	fail := func(reason agentv1.TunnelDialFailureReason, message string) {
		c.send(&agentv1.ControlRequest{Message: &agentv1.ControlRequest_DialFailed{DialFailed: &agentv1.TunnelDialFailed{
			DialId: dial.GetDialId(), Reason: reason, Message: message,
		}}})
	}
	c.m.mu.Lock()
	stopping := c.m.stopping
	c.m.mu.Unlock()
	if stopping {
		fail(agentv1.TunnelDialFailureReason_TUNNEL_DIAL_FAILURE_REASON_SHUTTING_DOWN, "the agent is shutting down")
		return
	}
	if c.m.streams.Add(1) > int64(c.m.cfg.TunnelMaxStreams) {
		c.m.streams.Add(-1)
		fail(agentv1.TunnelDialFailureReason_TUNNEL_DIAL_FAILURE_REASON_STREAM_LIMIT, "the agent's stream budget is spent")
		return
	}
	c.streams.Add(1)
	go func() {
		defer c.m.streamEnded(c)
		timeout := time.Duration(dial.GetOpenTimeoutMs()) * time.Millisecond
		if timeout <= 0 || timeout > time.Minute {
			timeout = c.m.cfg.RPCTimeout
		}
		dialCtx, cancel := context.WithTimeout(c.ctx, timeout)
		api, err := c.m.dialAPI(dialCtx)
		cancel()
		if err != nil {
			fail(agentv1.TunnelDialFailureReason_TUNNEL_DIAL_FAILURE_REASON_API_UNREACHABLE, "the agent could not connect to its Kubernetes API")
			return
		}
		if err := c.join(dial.GetDialId(), api); err != nil {
			// The acked dial would otherwise wait out its whole budget on the
			// gateway: say so, and end a connection that cannot open streams.
			fail(agentv1.TunnelDialFailureReason_TUNNEL_DIAL_FAILURE_REASON_SHUTTING_DOWN, "the connection can no longer open streams")
			c.close(err)
		}
	}()
}

// join runs one Data stream joined with one API connection until it ends; an
// error only when the stream could not be opened.
func (c *tunnelConnection) join(dialID string, api net.Conn) error {
	defer func() { _ = api.Close() }()
	streamCtx, cancel := context.WithCancel(metadata.AppendToOutgoingContext(c.ctx, tunnelwire.DialIDMetadataKey, dialID))
	defer cancel()
	stream, err := c.client.Data(streamCtx)
	if err != nil {
		return fmt.Errorf("open a data stream: %w", err)
	}
	upstream := make(chan error, 1)
	go func() { upstream <- sendAPIData(stream, api) }()
	// The gateway ends the stream once both sides closed, or at once on an
	// error: either way the API connection is done with.
	_ = receiveAPIData(stream, api)
	cancel()
	_ = api.Close()
	<-upstream
	return nil
}

// sendAPIData copies what the API sends to the stream; its EOF becomes
// close_write. gRPC serializes a message before Send returns, so the buffer
// is reused.
func sendAPIData(stream agentv1.AgentTunnelService_DataClient, api net.Conn) error {
	buffer := make([]byte, tunnelwire.MaxChunkBytes)
	for {
		n, err := api.Read(buffer)
		if n > 0 {
			if sendErr := stream.Send(&agentv1.DataRequest{Chunk: &agentv1.DataRequest_Data{Data: buffer[:n]}}); sendErr != nil {
				return sendErr
			}
		}
		if errors.Is(err, io.EOF) {
			return stream.Send(&agentv1.DataRequest{Chunk: &agentv1.DataRequest_CloseWrite{CloseWrite: true}})
		}
		if err != nil {
			return err
		}
	}
}

// receiveAPIData writes what the gateway sends to the API until the stream
// ends; close_write half-closes the API connection. nil: the stream ended OK.
func receiveAPIData(stream agentv1.AgentTunnelService_DataClient, api net.Conn) error {
	for {
		message, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		switch body := message.GetChunk().(type) {
		case *agentv1.DataResponse_Data:
			if _, err := api.Write(body.Data); err != nil {
				return err
			}
		case *agentv1.DataResponse_CloseWrite:
			if halfCloser, ok := api.(interface{ CloseWrite() error }); ok {
				_ = halfCloser.CloseWrite()
			}
		}
	}
}
