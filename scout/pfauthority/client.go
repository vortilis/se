// client.go provides the TLS authority client and a bounded single-reader
// policy subscription. The projected ServiceAccount token is read per RPC and
// the projected CA per TLS handshake.
//
// The authority is reached through a Service whose only endpoint is the
// leader, but an open HTTP/2 connection stays pinned to the replica it was
// opened to. After leadership moves, every call over it reaches the former
// leader, which refuses with "not leader" (IsNotLeader) — for as long as both
// pods live. On that refusal the client opens a new connection, which the
// Service routes to the current leader. A former leader that is gone or
// unreachable says nothing; keepalive pings fail that connection instead.
package pfauthority

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

type rotatingTokenCredentials struct{ path string }

func (c rotatingTokenCredentials) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	raw, err := os.ReadFile(c.path)
	if err != nil {
		return nil, fmt.Errorf("read projected authority token: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return nil, fmt.Errorf("projected authority token is empty")
	}
	return map[string]string{"authorization": "Bearer " + token}, nil
}

func (rotatingTokenCredentials) RequireTransportSecurity() bool { return true }

// Client implements remotepf.PortForwardAuthority over TLS.
type Client struct {
	// newConn opens a connection to the authority Service; nil (a client
	// built around a fixed transport, as in tests) never reconnects.
	newConn func() (*grpc.ClientConn, error)
	// now is the clock of the reconnect pacing (time.Now when nil).
	now func() time.Time

	mu            sync.Mutex // guards conn, client, lastReconnect, closed
	conn          *grpc.ClientConn
	client        controlv1.PortForwardAuthorityServiceClient
	lastReconnect time.Time
	closed        bool

	rpcTimeout    time.Duration
	queueCapacity int
}

// controlBatchSessionLimit keeps complete unary authority messages well below
// the independently configured control-message byte limit. The protocol caps
// identifiers at the service boundary; 64 entries remain below the minimum
// supported 64 KiB authority message size.
const controlBatchSessionLimit = 64

// PartialReconcileError reports that earlier idempotent batches reached the
// authority before a later batch failed. Retrying the complete request is safe:
// the authority reuses each already-created per-session lease.
type PartialReconcileError struct {
	CompletedBatches int
	Err              error
}

func (e *PartialReconcileError) Error() string {
	return fmt.Sprintf("port-forward reconcile failed after %d completed batches: %v", e.CompletedBatches, e.Err)
}

func (e *PartialReconcileError) Unwrap() error { return e.Err }

// NewClient verifies the configured CA and server name. Dialing is lazy, but
// every RPC is protected by TLS and freshly loaded projected-token metadata.
func NewClient(address, caFile, serverName, tokenFile string, rpcTimeout time.Duration, queueCapacity int) (*Client, error) {
	tlsConfig, err := authorityClientTLSConfig(caFile, serverName)
	if err != nil {
		return nil, err
	}
	return newReconnectingClient(func() (*grpc.ClientConn, error) {
		return grpc.NewClient(address,
			grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)),
			grpc.WithPerRPCCredentials(rotatingTokenCredentials{path: tokenFile}),
			// A gone or unreachable replica answers nothing: pings fail the
			// connection, and gRPC redials through the Service (server.go).
			grpc.WithKeepaliveParams(keepalive.ClientParameters{
				Time: clientKeepaliveTime, Timeout: clientKeepaliveTimeout, PermitWithoutStream: true,
			}),
		)
	}, rpcTimeout, queueCapacity)
}

// newReconnectingClient opens the first connection with newConn and keeps
// newConn for the reconnects after a "not leader" refusal.
func newReconnectingClient(newConn func() (*grpc.ClientConn, error), rpcTimeout time.Duration, queueCapacity int) (*Client, error) {
	conn, err := newConn()
	if err != nil {
		return nil, fmt.Errorf("create authority client: %w", err)
	}
	return &Client{
		newConn: newConn, conn: conn, client: controlv1.NewPortForwardAuthorityServiceClient(conn),
		rpcTimeout: rpcTimeout, queueCapacity: queueCapacity,
	}, nil
}

// current is the client of the connection in use.
func (c *Client) current() controlv1.PortForwardAuthorityServiceClient {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.client
}

// observe passes err through, opening a new connection first when err is a
// "not leader" refusal: the next call then reaches the current leader.
func (c *Client) observe(err error) error {
	if IsNotLeader(err) {
		c.reconnect()
	}
	return err
}

// reconnect replaces the connection, at most once per RPC timeout: during a
// leadership move every call in flight is refused at once, and one new
// connection serves them all. The replaced connection is closed — every call
// over it reaches a replica that refuses anyway. A failed open keeps the old
// connection; the next refusal tries again.
func (c *Client) reconnect() {
	c.mu.Lock()
	if c.newConn == nil || c.closed {
		c.mu.Unlock()
		return
	}
	now := time.Now()
	if c.now != nil {
		now = c.now()
	}
	if !c.lastReconnect.IsZero() && now.Sub(c.lastReconnect) < c.rpcTimeout {
		c.mu.Unlock()
		return
	}
	conn, err := c.newConn()
	if err != nil {
		c.mu.Unlock()
		return
	}
	old := c.conn
	c.conn, c.client, c.lastReconnect = conn, controlv1.NewPortForwardAuthorityServiceClient(conn), now
	c.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
}

// authorityClientTLSConfig checks the CA once to fail fast at startup, then
// verifies every new handshake against a freshly read CA: the
// projected CA file can change on rotation, and a reconnect must trust the
// current one without a restart. Same shape as the registry client.
func authorityClientTLSConfig(caFile, serverName string) (*tls.Config, error) {
	if _, err := loadAuthorityRoots(caFile); err != nil {
		return nil, err
	}
	return &tls.Config{
		ServerName: serverName,
		// Verification is performed below with freshly loaded roots. This is not
		// a trust bypass: every handshake runs x509.Verify with DNSName.
		InsecureSkipVerify: true, //nolint:gosec
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return fmt.Errorf("authority server certificate is required")
			}
			roots, err := loadAuthorityRoots(caFile)
			if err != nil {
				return err
			}
			intermediates := x509.NewCertPool()
			for _, certificate := range state.PeerCertificates[1:] {
				intermediates.AddCert(certificate)
			}
			_, err = state.PeerCertificates[0].Verify(x509.VerifyOptions{
				Roots: roots, Intermediates: intermediates, DNSName: serverName,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			return err
		},
	}, nil
}

func loadAuthorityRoots(caFile string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read authority CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("authority CA contains no certificates")
	}
	return roots, nil
}

// Close releases the underlying client connection; no reconnect follows.
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	c.closed = true
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		return nil
	}
	return conn.Close()
}

func (c *Client) unaryContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, c.rpcTimeout)
}

func (c *Client) AdmitPortForward(ctx context.Context, req *controlv1.AdmitPortForwardRequest) (*controlv1.AdmitPortForwardResponse, error) {
	callCtx, cancel := c.unaryContext(ctx)
	defer cancel()
	response, err := c.current().AdmitPortForward(callCtx, req)
	return response, c.observe(err)
}

func (c *Client) ReconcilePortForwards(ctx context.Context, req *controlv1.ReconcilePortForwardsRequest) (*controlv1.ReconcilePortForwardsResponse, error) {
	if req == nil || len(req.GetActiveSessions()) <= controlBatchSessionLimit {
		return c.reconcileBatch(ctx, req)
	}
	merged := &controlv1.ReconcilePortForwardsResponse{}
	completed := 0
	for start := 0; start < len(req.GetActiveSessions()); start += controlBatchSessionLimit {
		end := start + controlBatchSessionLimit
		if end > len(req.GetActiveSessions()) {
			end = len(req.GetActiveSessions())
		}
		batch := &controlv1.ReconcilePortForwardsRequest{
			PfInstanceId:           req.GetPfInstanceId(),
			ObservedAuthorityEpoch: req.GetObservedAuthorityEpoch(),
			ActiveSessions:         req.GetActiveSessions()[start:end],
		}
		response, err := c.reconcileBatch(ctx, batch)
		if err != nil {
			if completed != 0 {
				return nil, &PartialReconcileError{CompletedBatches: completed, Err: err}
			}
			return nil, err
		}
		if merged.AuthorityEpoch == "" {
			merged.AuthorityEpoch = response.GetAuthorityEpoch()
			merged.SnapshotSequence = response.GetSnapshotSequence()
			merged.DeploymentAllowed = response.GetDeploymentAllowed()
		} else if response.GetAuthorityEpoch() != merged.GetAuthorityEpoch() {
			return nil, &PartialReconcileError{CompletedBatches: completed + 1, Err: ErrPolicyEpoch}
		} else if response.GetSnapshotSequence() < merged.GetSnapshotSequence() {
			return nil, &PartialReconcileError{CompletedBatches: completed + 1, Err: ErrPolicyGap}
		} else {
			// Heartbeats and ordered policy updates may legitimately advance the
			// feed between batches. Freshness remains closed until the consumer
			// catches the stream up through this maximum sequence.
			merged.SnapshotSequence = response.GetSnapshotSequence()
			merged.DeploymentAllowed = response.GetDeploymentAllowed()
		}
		merged.Sessions = append(merged.Sessions, response.GetSessions()...)
		completed++
	}
	return merged, nil
}

func (c *Client) reconcileBatch(ctx context.Context, req *controlv1.ReconcilePortForwardsRequest) (*controlv1.ReconcilePortForwardsResponse, error) {
	callCtx, cancel := c.unaryContext(ctx)
	defer cancel()
	response, err := c.current().ReconcilePortForwards(callCtx, req)
	return response, c.observe(err)
}

func (c *Client) TouchPortForwards(ctx context.Context, req *controlv1.TouchPortForwardsRequest) (*controlv1.TouchPortForwardsResponse, error) {
	if req == nil || len(req.GetLeases()) <= controlBatchSessionLimit {
		return c.touchBatch(ctx, req)
	}
	merged := &controlv1.TouchPortForwardsResponse{}
	for start := 0; start < len(req.GetLeases()); start += controlBatchSessionLimit {
		end := start + controlBatchSessionLimit
		if end > len(req.GetLeases()) {
			end = len(req.GetLeases())
		}
		batch := &controlv1.TouchPortForwardsRequest{
			PfInstanceId:   req.GetPfInstanceId(),
			AuthorityEpoch: req.GetAuthorityEpoch(),
			Leases:         req.GetLeases()[start:end],
		}
		response, err := c.touchBatch(ctx, batch)
		if err != nil {
			return nil, err
		}
		if merged.AuthorityEpoch == "" {
			merged.AuthorityEpoch = response.GetAuthorityEpoch()
		} else if response.GetAuthorityEpoch() != merged.GetAuthorityEpoch() {
			return nil, ErrPolicyEpoch
		}
		if response.GetSequence() > merged.GetSequence() {
			merged.Sequence = response.GetSequence()
		}
		merged.Leases = append(merged.Leases, response.GetLeases()...)
	}
	return merged, nil
}

func (c *Client) touchBatch(ctx context.Context, req *controlv1.TouchPortForwardsRequest) (*controlv1.TouchPortForwardsResponse, error) {
	callCtx, cancel := c.unaryContext(ctx)
	defer cancel()
	response, err := c.current().TouchPortForwards(callCtx, req)
	return response, c.observe(err)
}

func (c *Client) ReleasePortForward(ctx context.Context, req *controlv1.ReleasePortForwardRequest) (*controlv1.ReleasePortForwardResponse, error) {
	callCtx, cancel := c.unaryContext(ctx)
	defer cancel()
	response, err := c.current().ReleasePortForward(callCtx, req)
	return response, c.observe(err)
}

// Subscribe starts exactly one Recv owner and bounded event dispatch. A
// follower refuses the feed at its first Recv; that refusal reconnects too.
func (c *Client) Subscribe(ctx context.Context, req *controlv1.WatchPortForwardPolicyRequest) (PolicySubscription, error) {
	streamCtx, cancel := context.WithCancel(ctx)
	stream, err := c.current().WatchPortForwardPolicy(streamCtx, req)
	if err != nil {
		cancel()
		return nil, c.observe(err)
	}
	sub := &clientSubscription{events: make(chan *controlv1.WatchPortForwardPolicyResponse, c.queueCapacity), cancel: cancel, done: make(chan struct{})}
	go sub.receive(stream, c.observe)
	return sub, nil
}

type clientSubscription struct {
	events chan *controlv1.WatchPortForwardPolicyResponse
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

// receive owns Recv; observe sees the error that ends the feed.
func (s *clientSubscription) receive(stream controlv1.PortForwardAuthorityService_WatchPortForwardPolicyClient, observe func(error) error) {
	defer close(s.done)
	defer close(s.events)
	for {
		event, err := stream.Recv()
		if err != nil {
			observe(err)
			return
		}
		select {
		case s.events <- event:
		case <-stream.Context().Done():
			return
		default:
			// A slow consumer must reconnect and resync rather than growing
			// memory or silently dropping an ordered event.
			s.cancel()
			return
		}
	}
}

func (s *clientSubscription) Events() <-chan *controlv1.WatchPortForwardPolicyResponse {
	return s.events
}

func (s *clientSubscription) Unsubscribe() {
	s.once.Do(func() {
		s.cancel()
		<-s.done
	})
}

var _ AuthorityClient = (*Client)(nil)
var _ PolicySubscription = (*clientSubscription)(nil)
