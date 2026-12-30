// admission.go serves an agent's Control stream: Hello, admission of the
// connection, Welcome, and then the agent's acknowledgments, dial failures
// and retirement notices, while the gateway sends dials, replica-count
// changes and its own drain notice.
//
// ADMISSION. Before any API read: the protocol version, the replica's drain
// state, and the duplicate check — the same certificate already served on
// this replica while the agent says it holds this replica (held_replicas) is
// a reconnect the agent will drop, refused with AlreadyExists; the same
// certificate the agent no longer holds is a half-open connection it lost,
// replaced. The hello bound ends with Hello; the rest has its own bound (the
// connect timeout). Then the certificate is authenticated against the
// registration and its route host, the coordinator admits it (handover:
// registry agent_sessions.go), Pending becomes Active, the live record is
// attached, the "agent upgrade required" mark is cleared, and a display name
// the Hello carries is stored when it differs from the recorded one or comes
// from a more recently started process. Only a
// certificate the registry refuses is Unauthenticated; a failing API is
// Unavailable, and a protocol version this replica does not speak carries
// PROTOCOL_UNSUPPORTED. If activation or Attach fails after the coordinator
// admitted the connection, the handover already happened: the previous
// connection keeps serving as the outgoing one until the agent retries. Logs
// never carry certificate or token material.
//
// LIFETIME. The connection lives until the agent ends it, the transport dies,
// the session is cancelled (revoke, recovery, another CA key, the
// registration's removal, a third connection of the instance), its
// certificate expires, or the gateway closes it (unfit and empty, or stopping).
package agenttunnel

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// agentService serves AgentTunnelService on the agent listener.
type agentService struct {
	agentv1.UnimplementedAgentTunnelServiceServer
	g *Gateway
}

func (s agentService) Control(stream agentv1.AgentTunnelService_ControlServer) error {
	return s.g.control(stream)
}

const (
	// outboxSize bounds the messages queued for one agent; a dial that finds
	// it full marks the connection unfit instead of waiting.
	outboxSize = 256
	// closeAfterControl lets the agent receive the ending status before the
	// gateway closes a transport whose Control stream ended; a real agent
	// closes its side at once.
	closeAfterControl = 5 * time.Second
	// markTimeout bounds the upgrade mark's and the display name's writes.
	markTimeout = 10 * time.Second
)

var (
	errCertificateExpired = errors.New("agent certificate expired")
	errUnfitClosed        = errors.New("agent connection closed after it stayed unfit and empty")
	errGatewayStopping    = errors.New("gateway replica stopping")
	errControlSend        = errors.New("agent control stream send failed")
)

func (g *Gateway) control(stream agentv1.AgentTunnelService_ControlServer) error {
	ctx := stream.Context()
	tr, certificate, err := transportPeer(ctx)
	if err != nil {
		return err
	}
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	hello := first.GetHello()
	if err := g.checkHello(tr, hello); err != nil {
		tunnelConnects.WithLabelValues(connectRefused).Inc()
		return err
	}
	tr.helloReceived()
	// However the stream ends, refused or after it served: the certificate of a
	// revoked agent passes TLS until it expires, and connections that were
	// refused and kept open would take the slots of the other agents.
	defer func() { time.AfterFunc(closeAfterControl, tr.close) }()
	if g.duplicate(certificate, hello) {
		tunnelConnects.WithLabelValues(connectRefused).Inc()
		g.logger.TypedWithFields(logpkg.LogTypeGRPC, map[string]any{"instance_id": hello.GetInstanceId()}).
			Debug("Agent tunnel connection refused: the agent already holds one to this replica")
		return status.Error(codes.AlreadyExists, "this agent instance already holds a connection to this gateway replica")
	}
	// Admission reads the API: its own bound, so a slow API during a
	// reconnect storm delays admissions instead of cutting them at the hello
	// bound.
	admitCtx, cancelAdmit := context.WithTimeout(ctx, g.cfg.ConnectTimeout)
	conn, cleanup, err := g.admit(admitCtx, tr, certificate, hello)
	cancelAdmit()
	if err != nil {
		tunnelConnects.WithLabelValues(connectRefused).Inc()
		return err
	}
	tunnelConnects.WithLabelValues(connectAdmitted).Inc()
	ready := g.replicas.current()
	if err := stream.Send(&agentv1.ControlResponse{Message: &agentv1.ControlResponse_Welcome{Welcome: &agentv1.TunnelWelcome{
		ReplicaId: g.replicaID, ReadyReplicas: uint32(ready), ProtocolVersion: tunnelwire.ProtocolVersion, //nolint:gosec // a replica count
		MaxStreamsPerConnection: uint32(g.cfg.MaxStreamsPerAgentConnection), //nolint:gosec // validated
	}}}); err != nil {
		cleanup(err)
		return err
	}
	fields := map[string]any{"cluster_id": conn.clusterID, "instance_id": conn.instanceID, "agent_version": boundedLabel(hello.GetAgentVersion())}
	g.logger.TypedWithFields(logpkg.LogTypeGRPC, fields).Info("Agent tunnel connected")
	go g.sendControl(conn, stream, ready)
	received := make(chan error, 1)
	go func() { received <- g.receiveControl(conn, stream) }()
	var cause error
	select {
	case cause = <-received:
	case <-conn.session.Done():
		cause = conn.session.Err()
	case <-conn.ctx.Done():
		cause = context.Cause(conn.ctx)
	}
	cleanup(cause)
	fields["reason"] = causeLabel(cause)
	tunnelDisconnects.WithLabelValues(causeLabel(cause)).Inc()
	g.logger.TypedWithFields(logpkg.LogTypeGRPC, fields).Info("Agent tunnel disconnected")
	return controlStatus(cause)
}

// checkHello runs the admission checks that need no API read.
func (g *Gateway) checkHello(tr *transport, hello *agentv1.TunnelHello) error {
	switch {
	case hello == nil:
		return status.Error(codes.InvalidArgument, "the first message must be hello")
	case !validInstanceID(hello.GetInstanceId()):
		return status.Error(codes.InvalidArgument, "one valid agent instance ID is required")
	case hello.GetProtocolVersion() != tunnelwire.ProtocolVersion:
		return tunnelwire.Error(codes.FailedPrecondition, tunnelwire.ReasonProtocolUnsupported,
			fmt.Sprintf("tunnel protocol version %d is not supported", hello.GetProtocolVersion()))
	case g.draining.Load():
		return status.Error(codes.Unavailable, "the gateway replica is draining")
	case g.table.transportTaken(tr):
		return status.Error(codes.FailedPrecondition, "the connection already carries a control stream")
	}
	return nil
}

// duplicate: this replica already serves the instance under this exact
// certificate, and the agent says it holds this replica (ADMISSION).
func (g *Gateway) duplicate(certificate *x509.Certificate, hello *agentv1.TunnelHello) bool {
	if !slices.Contains(hello.GetHeldReplicas(), g.replicaID) {
		return false
	}
	clusterID, publicKeyHash, serial, err := registry.AgentCertificateKey(certificate, g.now())
	if err != nil {
		return false // full authentication rejects it with the usual status
	}
	return g.sessions.HoldsTunnel(clusterID, hello.GetInstanceId(), serial, publicKeyHash)
}

// admit authenticates and admits one connection and registers it. cleanup
// ends it with a cause and releases everything admit took.
func (g *Gateway) admit(ctx context.Context, tr *transport, certificate *x509.Certificate, hello *agentv1.TunnelHello) (*agentConn, func(error), error) {
	instanceID := hello.GetInstanceId()
	principal, registration, err := g.store.AuthenticateAgentCertificate(ctx, certificate)
	if err != nil {
		// Only a certificate the registry does not accept is Unauthenticated;
		// a slow or failing API is Unavailable and the agent just retries.
		return nil, nil, admissionStatus(err)
	}
	if !certificateRoutesTo(certificate, registration.RouteHost) || !principal.ExpiresAt.After(g.now()) {
		return nil, nil, status.Error(codes.Unauthenticated, "agent identity is not current")
	}
	session, err := g.sessions.AdmitTunnel(ctx, principal, instanceID, func(recheckCtx context.Context) (registry.AgentPrincipal, registry.Registration, error) {
		return g.store.AuthenticateAgentCertificate(recheckCtx, certificate)
	})
	if err != nil {
		return nil, nil, admissionStatus(err)
	}
	// Within the admission bound, and ended with the session.
	activateCtx, stopActivate := context.WithCancel(ctx)
	stopWithSession := context.AfterFunc(session.Context(), stopActivate)
	_, err = g.store.ActivateAgentTunnel(activateCtx, principal, registration.UID, registration.RouteHost)
	stopWithSession()
	stopActivate()
	if err != nil {
		session.Close()
		return nil, nil, admissionStatus(err)
	}
	liveHandle, err := g.live.Attach(principal.ClusterID, instanceID, g.now().UTC())
	if err != nil {
		session.Close()
		return nil, nil, admissionStatus(err)
	}
	// After Attach: a WatchLifecycle of an old agent instance that marked the
	// registration meanwhile is undone here (enrollment.observeTunnelProtocol).
	go g.clearUpgradeMark(principal.ClusterID)
	if registration.DisplayName != "" {
		g.names.Store(principal.ClusterID, registration.DisplayName)
	}
	// The registration read above already says whether the report is news: a
	// reconnect of the process already recorded costs no write. A newer
	// process with the same name is recorded too, so an older one that
	// reconnects during a rollout cannot bring back its name.
	if name, started := hello.GetDisplayName(), hello.GetStartedAtUnixNano(); name != "" &&
		(name != registration.AgentDisplayName || started > registration.AgentDisplayNameStartedAt) {
		go g.recordAgentDisplayName(principal.ClusterID, name, started)
	}
	connCtx, cancel := context.WithCancelCause(context.Background())
	expiry := time.AfterFunc(principal.ExpiresAt.Sub(g.now()), func() { cancel(errCertificateExpired) })
	conn := &agentConn{
		transport: tr, clusterID: principal.ClusterID, instanceID: instanceID, session: session,
		connectedAt: g.now(), outbox: make(chan *agentv1.ControlResponse, outboxSize),
		replicasChanged: make(chan struct{}, 1), ctx: connCtx, cancel: cancel,
	}
	if err := g.table.add(conn); err != nil {
		expiry.Stop()
		cancel(err)
		liveHandle.Close()
		session.Close()
		return nil, nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	cleanup := func(cause error) {
		expiry.Stop()
		cancel(cause)
		g.table.remove(conn)
		liveHandle.Close()
		session.Close()
	}
	return conn, cleanup, nil
}

// sendControl is the only sender on the Control stream.
func (g *Gateway) sendControl(conn *agentConn, stream agentv1.AgentTunnelService_ControlServer, announced int) {
	draining := g.drainSignal()
	for {
		var message *agentv1.ControlResponse
		select {
		case <-conn.ctx.Done():
			return
		case message = <-conn.outbox:
		case <-conn.replicasChanged:
			ready := g.replicas.current()
			if ready == announced {
				continue
			}
			announced = ready
			message = &agentv1.ControlResponse{Message: &agentv1.ControlResponse_ReplicaSet{ReplicaSet: &agentv1.TunnelReplicaSet{
				ReadyReplicas: uint32(ready), //nolint:gosec // a replica count
			}}}
		case <-draining:
			draining = nil
			message = &agentv1.ControlResponse{Message: &agentv1.ControlResponse_Draining{Draining: &agentv1.TunnelDraining{}}}
		}
		if err := stream.Send(message); err != nil {
			conn.cancel(errControlSend)
			return
		}
	}
}

// receiveControl handles the agent's messages until the stream ends.
func (g *Gateway) receiveControl(conn *agentConn, stream agentv1.AgentTunnelService_ControlServer) error {
	for {
		message, err := stream.Recv()
		if err != nil {
			return err
		}
		switch body := message.GetMessage().(type) {
		case *agentv1.ControlRequest_DialAck:
			if g.table.acknowledge(conn, body.DialAck.GetDialId()) {
				g.logger.TypedWithFields(logpkg.LogTypeGRPC, map[string]any{"cluster_id": conn.clusterID, "instance_id": conn.instanceID}).
					Info("Agent tunnel connection acknowledged a dial again; it takes new dials again")
			}
		case *agentv1.ControlRequest_DialFailed:
			g.table.failDial(conn, body.DialFailed)
		case *agentv1.ControlRequest_Retiring:
			g.table.setRetiring(conn, body.Retiring.GetReason())
		default:
			return status.Error(codes.InvalidArgument, "unexpected control message")
		}
	}
}

func (g *Gateway) clearUpgradeMark(clusterID string) {
	ctx, cancel := context.WithTimeout(context.Background(), markTimeout)
	defer cancel()
	changed, err := g.store.SetAgentUpgradeRequired(ctx, clusterID, false)
	entry := g.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{"cluster_id": clusterID})
	switch {
	case err != nil:
		entry.WithField("error", err.Error()).Warn("Agent upgrade mark could not be cleared")
	case changed:
		entry.Info("Agent upgrade mark cleared: the agent connected with the current tunnel protocol")
	}
}

// recordAgentDisplayName stores the name the agent reported in its Hello, with
// its process start time. Best effort: a failed write never refuses the
// tunnel, the next connection tries again.
func (g *Gateway) recordAgentDisplayName(clusterID, name string, startedAt int64) {
	ctx, cancel := context.WithTimeout(context.Background(), markTimeout)
	defer cancel()
	changed, err := g.store.SetAgentDisplayName(ctx, clusterID, name, startedAt)
	entry := g.logger.TypedWithFields(logpkg.LogTypeGRPC, map[string]any{"cluster_id": clusterID})
	switch {
	case err != nil:
		entry.WithField("error", err.Error()).Warn("Agent display name could not be recorded")
	case changed:
		entry.Info("Agent display name recorded: the agent reported another name")
	}
}

// admissionStatus maps an admission failure to the status the agent acts on:
// Aborted (an older certificate) is retried and is no reason to recover.
func admissionStatus(err error) error {
	switch {
	case errors.Is(err, registry.ErrAgentTunnelStale):
		return status.Error(codes.Aborted, "a newer certificate of this agent instance is served")
	case errors.Is(err, registry.ErrLiveClusterLimit), errors.Is(err, registry.ErrLiveInstanceLimit):
		return status.Error(codes.ResourceExhausted, "agent tunnel capacity reached")
	case errors.Is(err, registry.ErrInvalidAgentCertificate), errors.Is(err, registry.ErrAgentCAKeyChanged), errors.Is(err, registry.ErrAgentSessionLifecycle):
		return status.Error(codes.Unauthenticated, "agent identity is not current")
	default:
		return status.Error(codes.Unavailable, "agent tunnel admission failed")
	}
}

// controlStatus is the status an ended Control stream reports.
func controlStatus(cause error) error {
	switch {
	case errors.Is(cause, registry.ErrAgentSessionLifecycle), errors.Is(cause, registry.ErrAgentCAKeyChanged):
		return status.Error(codes.Unauthenticated, "agent identity is not current")
	case errors.Is(cause, registry.ErrAgentSessionReplaced), errors.Is(cause, registry.ErrAgentTunnelHandedOver):
		return status.Error(codes.Aborted, "a newer connection of this agent instance took over")
	case errors.Is(cause, errCertificateExpired):
		return status.Error(codes.Unavailable, "the connection's certificate expired")
	case errors.Is(cause, errUnfitClosed):
		return status.Error(codes.Unavailable, "the connection stayed unfit for dials")
	case errors.Is(cause, errGatewayStopping):
		return status.Error(codes.Unavailable, "the gateway replica stopped")
	default:
		if _, ok := status.FromError(cause); ok && cause != nil {
			return cause
		}
		return status.Error(codes.Unavailable, "agent tunnel connection ended")
	}
}

// causeLabel is a short log label for why a connection ended.
func causeLabel(cause error) string {
	switch {
	case errors.Is(cause, errCertificateExpired):
		return "certificate expired"
	case errors.Is(cause, errUnfitClosed):
		return "unfit"
	case errors.Is(cause, errGatewayStopping):
		return "gateway stopping"
	case errors.Is(cause, registry.ErrAgentTunnelHandedOver), errors.Is(cause, registry.ErrAgentSessionReplaced):
		return "replaced"
	case errors.Is(cause, registry.ErrAgentSessionLifecycle), errors.Is(cause, registry.ErrAgentCAKeyChanged):
		return "identity not current"
	case cause == nil:
		return "ended"
	}
	if st, ok := status.FromError(cause); ok {
		return strings.ToLower(st.Code().String())
	}
	return "ended"
}

func validInstanceID(value string) bool {
	return utf8.ValidString(value) && utf8.RuneCountInString(value) >= 1 && utf8.RuneCountInString(value) <= 253 && strings.TrimSpace(value) == value
}

func certificateRoutesTo(certificate *x509.Certificate, routeHost string) bool {
	return certificate != nil && len(certificate.DNSNames) == 1 && certificate.DNSNames[0] == routeHost
}

// boundedLabel keeps an agent-supplied label short and printable for a log.
func boundedLabel(value string) string {
	value = strings.ToValidUTF8(value, "")
	for len(value) > 64 {
		_, size := utf8.DecodeLastRuneInString(value)
		value = value[:len(value)-size]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, value)
}
