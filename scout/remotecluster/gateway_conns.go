// gateway_conns.go keeps Scout's connections to the tunnel-gateway replicas:
// one gRPC connection per replica address, made on first use and shared by
// every tunneled connection to every agent cluster through that replica.
//
// A replica that leaves the headless Service's DNS answer (not ready, or
// stopping) takes no new dials, but its connection closes only once it
// carries no stream: a replica may blink its readiness under load, and a
// stopping one ends its streams itself after its drain window (or the
// keepalive notices it is gone). An address back in DNS reuses its
// connection. Dials try replicas whose connection is READY first, so a dead
// replica still listed does not eat the whole connect budget.
package remotecluster

import (
	"slices"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
)

type replicaConn struct {
	address string
	conn    *grpc.ClientConn
	streams int  // tunneled connections open through it
	listed  bool // in the latest DNS answer
}

// gatewayConns is safe for concurrent use.
type gatewayConns struct {
	dial func(address string) (*grpc.ClientConn, error)

	mu     sync.Mutex
	conns  map[string]*replicaConn
	closed bool
}

func newGatewayConns(dial func(string) (*grpc.ClientConn, error)) *gatewayConns {
	return &gatewayConns{dial: dial, conns: map[string]*replicaConn{}}
}

// sync records the latest DNS answer: an address no longer in it takes no
// new dial and closes once it carries nothing.
func (g *gatewayConns) sync(addresses []string) {
	var closing []*grpc.ClientConn
	g.mu.Lock()
	for address, replica := range g.conns {
		replica.listed = slices.Contains(addresses, address)
		if !replica.listed && replica.streams == 0 {
			closing = append(closing, replica.conn)
			delete(g.conns, address)
		}
	}
	g.mu.Unlock()
	for _, conn := range closing {
		_ = conn.Close()
	}
}

// readyFirst orders addresses (already shuffled) READY connections first;
// the order is otherwise kept.
func (g *gatewayConns) readyFirst(addresses []string) []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	ordered := make([]string, 0, len(addresses))
	var rest []string
	for _, address := range addresses {
		if replica := g.conns[address]; replica != nil && replica.conn.GetState() == connectivity.Ready {
			ordered = append(ordered, address)
		} else {
			rest = append(rest, address)
		}
	}
	return append(ordered, rest...)
}

// acquire returns the connection to address, made on first use, counting one
// more stream on it.
func (g *gatewayConns) acquire(address string) (*replicaConn, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil, ErrTunnelDialerUnavailable
	}
	replica := g.conns[address]
	if replica == nil {
		conn, err := g.dial(address)
		if err != nil {
			return nil, err
		}
		conn.Connect()
		replica = &replicaConn{address: address, conn: conn, listed: true}
		g.conns[address] = replica
	}
	replica.streams++
	return replica, nil
}

// release gives one stream back; an unlisted connection closes with its
// last stream.
func (g *gatewayConns) release(replica *replicaConn) {
	g.mu.Lock()
	replica.streams--
	closing := replica.streams == 0 && (!replica.listed || g.closed) && g.conns[replica.address] == replica
	if closing {
		delete(g.conns, replica.address)
	}
	g.mu.Unlock()
	if closing {
		_ = replica.conn.Close()
	}
}

// close ends every connection that carries nothing; the others close with
// their last stream.
func (g *gatewayConns) close() {
	var closing []*grpc.ClientConn
	g.mu.Lock()
	g.closed = true
	for address, replica := range g.conns {
		if replica.streams == 0 {
			closing = append(closing, replica.conn)
			delete(g.conns, address)
		}
	}
	g.mu.Unlock()
	for _, conn := range closing {
		_ = conn.Close()
	}
}
