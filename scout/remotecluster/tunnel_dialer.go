// tunnel_dialer.go dials remote-cluster API connections through the agent
// tunnel: one Dial stream per connection, on a connection to a
// tunnel-gateway replica that Scout keeps (gateway_conns.go). Dials are
// bounded in count and admitted by the access-credential cache
// (TunnelAuthorizer): the current version or a routine predecessor of it,
// checked under r.mu together with the tunnel's registration, so
// a dial either registers before an invalidation sweeps the cluster's tunnels
// or is refused by the cache after it. Lock order r.mu → cache: the cache
// never calls back into the dialer while holding its lock. A stream's own flow
// control keeps a slow reader on its own connection (stream_conn.go).
package remotecluster

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/enterprise/tcpopt"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
	"vortilis.com/vorpilot/internal/kubernetes"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

var (
	ErrTunnelConnectionLimit       = errors.New("remote cluster tunnel connection limit reached")
	ErrTunnelCredentialInvalidated = errors.New("remote cluster tunnel credential was invalidated")
	// ErrTunnelGatewayUnreachable: Scout could not open its tunnel to the
	// gateway at all — the hub side, before any agent is involved, so it is not
	// taken for a missing or silent agent.
	ErrTunnelGatewayUnreachable = errors.New("remote cluster tunnel gateway is unreachable")
	// ErrTunnelAgentNotConnected marks a NO_AGENT refusal that every listed
	// gateway replica gave: no agent of the cluster is connected anywhere, an
	// outage health checks need not wait out (replicaRefusals).
	ErrTunnelAgentNotConnected = errors.New("no agent of the remote cluster is connected to any tunnel gateway replica")
)

// replicaAttemptBound caps the share of the connect budget one replica gets
// until it answers: a dead replica still listed in DNS must not eat the whole
// budget. Once the replica answered, the dial waits for the agent within the
// whole budget. A variable only so tests can shorten it.
var replicaAttemptBound = 3 * time.Second

// GatewayDialerResolver opens one tunnel stream per network connection, admits
// each through the access-credential cache and cancels a cluster's tunnels on
// any invalidation but a routine renewal.
type GatewayDialerResolver struct {
	cfg agentconfig.AgentEnrollmentConfig
	log *logpkg.Logger // optional
	// replicas is nil without SCOUT_AGENT_TUNNEL_REPLICAS_ADDRESS: every dial
	// then goes to TunnelAddress.
	replicas *gatewayReplicas
	// conns keeps one connection per replica; newConn makes them (and the
	// short-lived ones to TunnelAddress).
	conns   *gatewayConns
	newConn func(address string) (*grpc.ClientConn, error)

	ctx    context.Context
	cancel context.CancelFunc

	mu          sync.Mutex
	closed      bool
	nextToken   uint64
	activeCount int
	// active: a cluster's open tunnels, keyed by cluster ID.
	active map[string]map[uint64]context.CancelFunc
	// authorizer is the access-credential cache (Bind); nil refuses every dial.
	authorizer TunnelAuthorizer
}

// NewGatewayDialerResolver validates the tunnel settings. log may be nil.
func NewGatewayDialerResolver(cfg agentconfig.AgentEnrollmentConfig, log *logpkg.Logger) (*GatewayDialerResolver, error) {
	if !cfg.TunnelEnabled {
		return nil, errors.New("remote cluster tunnel is not enabled")
	}
	if cfg.TunnelAddress == "" || cfg.TunnelServerName == "" || cfg.TunnelConnectTimeout <= 0 || cfg.TunnelMaxConnections <= 0 {
		return nil, errors.New("remote cluster tunnel endpoint and bounds are required")
	}
	defaults := agentconfig.DefaultAgentEnrollmentConfig()
	if cfg.TunnelStreamWindow <= 0 {
		cfg.TunnelStreamWindow = defaults.TunnelStreamWindow
	}
	if cfg.TunnelReplicasRefresh <= 0 {
		cfg.TunnelReplicasRefresh = defaults.TunnelReplicasRefresh
	}
	var replicas *gatewayReplicas
	if cfg.TunnelReplicasAddress != "" {
		var err error
		if replicas, err = newGatewayReplicas(cfg.TunnelReplicasAddress, cfg.TunnelReplicasRefresh); err != nil {
			return nil, err
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	resolver := &GatewayDialerResolver{
		cfg: cfg, log: log, replicas: replicas,
		ctx: ctx, cancel: cancel,
		active: make(map[string]map[uint64]context.CancelFunc),
	}
	resolver.newConn = resolver.dialGateway
	resolver.conns = newGatewayConns(func(address string) (*grpc.ClientConn, error) { return resolver.newConn(address) })
	return resolver, nil
}

// dialGateway makes a connection to one gateway address: TLS with the client
// identity and CA read again for every handshake, the tunnel's flow control,
// keepalive, and TCP_NOTSENT_LOWAT on the socket. It never goes idle: a dial
// must not wait for a reconnect.
func (r *GatewayDialerResolver) dialGateway(address string) (*grpc.ClientConn, error) {
	tlsConfig := registry.ReloadingClientTLSConfig(r.cfg.RegistryClientCertFile, r.cfg.RegistryClientKeyFile, r.cfg.RegistryCAFile, r.cfg.TunnelServerName)
	options := append([]grpc.DialOption{
		grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)),
		grpc.WithContextDialer(dialTCPWithLowat),
		grpc.WithIdleTimeout(0),
	}, tunnelwire.DialOptions(r.cfg.TunnelStreamWindow, tunnelwire.ClientKeepaliveTime, tunnelwire.ClientKeepaliveTimeout)...)
	return grpc.NewClient(address, options...)
}

func dialTCPWithLowat(ctx context.Context, address string) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	_ = tcpopt.SetNotSentLowat(conn, tunnelwire.NotSentLowat)
	return conn, nil
}

// dialTarget is one gateway address a dial tries; cached addresses are
// replicas with a kept connection, the fallback gets a connection of its own.
type dialTarget struct {
	address string
	cached  bool
}

// gatewayTargets is the order in which one dial tries the gateway: the ready
// replicas, READY connections first, in random order; or the Service address
// when the replicas are not configured or not resolvable right now. The
// Service address gets a connection per dial: a kept one would pin every
// dial to one replica.
func (r *GatewayDialerResolver) gatewayTargets(ctx context.Context) []dialTarget {
	if r.replicas != nil {
		if addresses := r.replicas.shuffled(ctx); len(addresses) > 0 {
			r.conns.sync(addresses)
			targets := make([]dialTarget, 0, len(addresses))
			for _, address := range r.conns.readyFirst(addresses) {
				targets = append(targets, dialTarget{address: address, cached: true})
			}
			return targets
		}
	}
	return []dialTarget{{address: r.cfg.TunnelAddress}}
}

// connFor returns the connection a dial to target uses and how to give it
// back once the dial's stream is over.
func (r *GatewayDialerResolver) connFor(target dialTarget) (*grpc.ClientConn, func(), error) {
	if target.cached {
		replica, err := r.conns.acquire(target.address)
		if err != nil {
			return nil, nil, err
		}
		return replica.conn, func() { r.conns.release(replica) }, nil
	}
	conn, err := r.newConn(target.address)
	if err != nil {
		return nil, nil, err
	}
	return conn, func() { _ = conn.Close() }, nil
}

// mayTryNextReplica: another replica can help when this one was unreachable,
// is draining, holds no usable connection of the agent, is at its stream
// budget, or did not get an answer from the agent in time; or when the
// stream was refused before it opened (an older gateway, a GOAWAY). Nothing
// has been sent to the cluster at that point, so the retry cannot repeat a
// request. The agent's own failure to reach its API is not retried: every
// replica would relay it, and a silent API would eat the whole budget.
func mayTryNextReplica(err error) bool {
	if errors.Is(err, ErrTunnelGatewayUnreachable) {
		return true
	}
	switch tunnelwire.ReasonOf(err) {
	case tunnelwire.ReasonNoAgent, tunnelwire.ReasonGatewayDraining, tunnelwire.ReasonStreamLimit, tunnelwire.ReasonAgentTimeout:
		return true
	case "":
		code := status.Code(err)
		return code == codes.Unavailable || code == codes.Unimplemented
	default:
		return false
	}
}

func (r *GatewayDialerResolver) ResolveDialer(_ context.Context, snapshot registry.CachedAccessCredential, profile kubernetes.RemoteRestConfigProfile) (ContextDialer, error) {
	if snapshot.Credential == nil || snapshot.RegistrationUID == "" {
		return nil, registry.ErrAccessCredentialUnavailable
	}
	if profile != kubernetes.RemoteRestConfigProfileRequest && profile != kubernetes.RemoteRestConfigProfileLongLived {
		return nil, fmt.Errorf("unknown remote REST config profile %d", profile)
	}
	if snapshot.AuthorizationGeneration == 0 {
		return nil, ErrTunnelCredentialInvalidated
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, ErrTunnelDialerUnavailable
	}
	// No fence here: each dial asks the cache (beginAuthorization), the one
	// source of truth for which versions may still open a tunnel.
	return &gatewayVersionDialer{
		owner: r, clusterID: snapshot.Credential.GetClusterId(), version: snapshot.Version(), authorizationGeneration: snapshot.AuthorizationGeneration,
		target: net.JoinHostPort(snapshot.Credential.GetRouteHost(), fmt.Sprint(snapshot.Credential.GetApiPort())),
	}, nil
}

// Bind gives the dialer the access-credential cache that admits its dials.
// NewProvider binds it; an unbound dialer refuses every dial.
func (r *GatewayDialerResolver) Bind(authorizer TunnelAuthorizer) {
	r.mu.Lock()
	r.authorizer = authorizer
	r.mu.Unlock()
}

// Invalidate closes the cluster's tunnels on every invalidation but a routine
// renewal, also those opened after the invalidated version — a security or
// availability transition must end streams kept alive across earlier routine
// renewals. A routine renewal closes nothing: an upgraded PF/exec stream may
// finish on its connection, and new dials of its clients are still admitted.
func (r *GatewayDialerResolver) Invalidate(event registry.AccessCredentialInvalidation) {
	if event.RoutineRenewal && event.Reason == "credential-updated" {
		return
	}
	r.mu.Lock()
	cancellations := make([]context.CancelFunc, 0, len(r.active[event.ClusterID]))
	for _, cancel := range r.active[event.ClusterID] {
		cancellations = append(cancellations, cancel)
	}
	r.mu.Unlock()
	for _, cancel := range cancellations {
		cancel()
	}
}

func (r *GatewayDialerResolver) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	r.mu.Unlock()
	r.cancel()
	r.conns.close()
	return nil
}

// beginAuthorization admits one tunnel and registers it, both under r.mu: an
// Invalidate either finds the tunnel registered and cancels it, or comes after
// a cache change that refuses the dial (the cache sends invalidations only
// after its own state changed). AuthorizeTunnel takes no request lease, so a
// cluster with only idle tunnels stays evictable.
func (r *GatewayDialerResolver) beginAuthorization(clusterID string, version registry.AccessCredentialVersion, authorizationGeneration uint64) (context.Context, func(), error) {
	key := clusterID
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, nil, ErrTunnelDialerUnavailable
	}
	if r.authorizer == nil {
		r.mu.Unlock()
		return nil, nil, ErrTunnelCredentialInvalidated
	}
	if _, _, err := r.authorizer.AuthorizeTunnel(clusterID, version, authorizationGeneration); err != nil {
		r.mu.Unlock()
		return nil, nil, fmt.Errorf("%w: %w", ErrTunnelCredentialInvalidated, err)
	}
	if r.activeCount >= r.cfg.TunnelMaxConnections {
		r.mu.Unlock()
		return nil, nil, ErrTunnelConnectionLimit
	}
	if r.nextToken == math.MaxUint64 {
		r.mu.Unlock()
		return nil, nil, errors.New("remote cluster tunnel token space exhausted")
	}
	r.nextToken++
	token := r.nextToken
	tunnelCtx, cancel := context.WithCancel(r.ctx)
	if r.active[key] == nil {
		r.active[key] = make(map[uint64]context.CancelFunc)
	}
	r.active[key][token] = cancel
	r.activeCount++
	r.mu.Unlock()
	var once sync.Once
	finish := func() {
		once.Do(func() {
			cancel()
			r.mu.Lock()
			if entries := r.active[key]; entries != nil {
				if _, exists := entries[token]; exists {
					delete(entries, token)
					r.activeCount--
				}
				if len(entries) == 0 {
					delete(r.active, key)
				}
			}
			r.mu.Unlock()
		})
	}
	return tunnelCtx, finish, nil
}

type gatewayVersionDialer struct {
	owner                   *GatewayDialerResolver
	clusterID               string
	version                 registry.AccessCredentialVersion
	authorizationGeneration uint64
	target                  string
}

func (d *gatewayVersionDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" || address != d.target {
		return nil, fmt.Errorf("remote cluster tunnel target does not match the access credential")
	}
	tunnelCtx, finish, err := d.owner.beginAuthorization(d.clusterID, d.version, d.authorizationGeneration)
	if err != nil {
		return nil, err
	}
	trace := dialTraceFrom(ctx)
	// One connect budget covers every replica tried: a replica that stays
	// silent ends the dial exactly as a single gateway does.
	createCtx, cancelCreate := context.WithTimeout(ctx, d.owner.cfg.TunnelConnectTimeout)
	defer cancelCreate()
	targets := d.owner.gatewayTargets(createCtx)
	var refusals replicaRefusals
	for _, target := range targets {
		connection, dialErr := d.owner.dialThrough(createCtx, tunnelCtx, target, d.clusterID, address, trace, finish)
		if dialErr == nil {
			return connection, nil
		}
		refusals.add(dialErr)
		if createCtx.Err() != nil || !mayTryNextReplica(dialErr) {
			break
		}
	}
	finish()
	return nil, refusals.result(targets)
}

// replicaRefusals is what the replicas one dial tried answered. Like the
// gateway over the connections of one replica (agenttunnel/dial.go), the dial
// reports NO_AGENT only when no other refusal is known: a replica that could
// not answer, or did not serve, may hold the agent's connection. NO_AGENT from
// every listed replica means no agent is connected anywhere
// (ErrTunnelAgentNotConnected); from the Service address alone it says that of
// one replica only.
type replicaRefusals struct {
	noAgent int
	last    error
	other   error // the latest refusal other than NO_AGENT
}

func (r *replicaRefusals) add(err error) {
	r.last = err
	if tunnelwire.ReasonOf(err) == tunnelwire.ReasonNoAgent {
		r.noAgent++
		return
	}
	r.other = err
}

// result is the dial's error once it tried (some of) targets.
func (r replicaRefusals) result(targets []dialTarget) error {
	switch {
	case r.last == nil:
		return errors.New("no tunnel gateway address to dial")
	case tunnelwire.ReasonOf(r.last) != tunnelwire.ReasonNoAgent:
		return r.last
	case r.other != nil:
		return r.other
	case r.noAgent == len(targets) && targets[0].cached:
		return fmt.Errorf("%w: %w", ErrTunnelAgentNotConnected, r.last)
	}
	return r.last
}

// dialThrough opens one tunnel stream through one gateway address and waits
// for the agent to connect. On success the connection owns the stream and
// calls finish once it is over; on failure the stream is already cancelled.
//
// The stream lives on tunnelCtx, which has no deadline: opening it is part of
// connecting, so the connect budget ends it until it is open, and until
// the gateway answered (its response headers) at most replicaAttemptBound of
// it goes to this address.
func (r *GatewayDialerResolver) dialThrough(createCtx, tunnelCtx context.Context, target dialTarget, clusterID, remote string, trace *DialTrace, finish func()) (net.Conn, error) {
	trace.enter(DialStageGateway)
	conn, release, err := r.connFor(target)
	if err != nil {
		return nil, fmt.Errorf("%w: connect to the tunnel gateway: %w", ErrTunnelGatewayUnreachable, err)
	}
	streamCtx, cancelStream := context.WithCancel(tunnelCtx)
	fail := func(err error) (net.Conn, error) {
		cancelStream()
		release()
		return nil, err
	}
	answered, err := r.openStream(createCtx, streamCtx, cancelStream, conn, clusterID)
	if err != nil {
		return fail(err)
	}
	trace.enter(DialStageAgent)
	stopBound := context.AfterFunc(createCtx, cancelStream)
	first, err := answered.Recv()
	if !stopBound() && err == nil {
		err = fmt.Errorf("the agent did not connect in time: %w", context.Cause(createCtx))
	}
	if err == nil && first.GetOpened() == nil {
		err = status.Error(codes.Internal, "the gateway answered the dial without opened")
	}
	if err != nil {
		return fail(fmt.Errorf("dial remote cluster through tunnel: %w", err))
	}
	trace.enter(DialStageConnected)
	return newStreamConn(answered, cancelStream, remote, func() {
		release()
		finish()
	}), nil
}

// openStream opens the Dial stream, sends Open and waits for the gateway's
// response headers, within replicaAttemptBound of the budget. A stream that
// ends before its headers was refused by the gateway itself (draining, an
// older gateway) or never reached it.
func (r *GatewayDialerResolver) openStream(createCtx, streamCtx context.Context, cancelStream context.CancelFunc, conn *grpc.ClientConn, clusterID string) (controlv1.AgentTunnelDialService_DialClient, error) {
	attemptCtx, cancelAttempt := context.WithTimeout(createCtx, replicaAttemptBound)
	defer cancelAttempt()
	stopBound := context.AfterFunc(attemptCtx, cancelStream)
	stream, err := controlv1.NewAgentTunnelDialServiceClient(conn).Dial(streamCtx)
	if err == nil {
		budget := r.cfg.TunnelConnectTimeout
		if deadline, ok := createCtx.Deadline(); ok {
			budget = time.Until(deadline)
		}
		err = stream.Send(&controlv1.DialRequest{Frame: &controlv1.DialRequest_Open{Open: &controlv1.AgentTunnelOpen{
			ClusterId: clusterID, OpenTimeoutMs: uint32(max(budget, time.Millisecond) / time.Millisecond), //nolint:gosec // at most a minute
		}}})
	}
	var header map[string][]string
	if err == nil {
		header, err = stream.Header()
		if err == nil && header == nil {
			// Ended without headers: the status comes with Recv.
			_, err = stream.Recv()
		}
	}
	if !stopBound() && err == nil {
		err = context.Cause(attemptCtx)
	}
	switch {
	case err == nil:
		return stream, nil
	case tunnelwire.ReasonOf(err) != "":
		return nil, fmt.Errorf("open the tunnel stream: %w", err)
	default:
		return nil, fmt.Errorf("%w: open the tunnel stream: %w", ErrTunnelGatewayUnreachable, err)
	}
}

var _ TunnelDialerResolver = (*GatewayDialerResolver)(nil)
