// gateway_replicas.go lists the tunnel-gateway replicas a dial may use.
// Every replica holds its own connection to every agent; while an
// agent is still reaching a replica (after it started, a rollout or a network
// blip) that replica answers NO_AGENT, and the dial moves on to the next one.
// The replicas come from the headless Service's DNS records (ready Pods only),
// cached briefly so a dial does not cost a DNS query each time.
package remotecluster

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"sync"
	"time"
)

type hostLookup func(ctx context.Context, host string) ([]string, error)

// gatewayReplicas resolves and caches the replica addresses. One dial at a
// time refreshes an expired list, outside the lock and within one refresh
// interval, while the others use the list they have (a slow DNS must
// not queue every dial of the process behind it). A failed refresh keeps the
// previous list until the next interval; with no list at all the dial uses the
// Service address, which still reaches a random ready replica.
type gatewayReplicas struct {
	host, port string
	refresh    time.Duration
	lookup     hostLookup
	now        func() time.Time

	mu         sync.Mutex
	addresses  []string
	fetchedAt  time.Time // of the last attempt, failed or not
	refreshing bool
}

func newGatewayReplicas(address string, refresh time.Duration) (*gatewayReplicas, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || port == "" {
		return nil, errors.New("gateway replicas address must be host:port")
	}
	return &gatewayReplicas{host: host, port: port, refresh: refresh, lookup: net.DefaultResolver.LookupHost, now: time.Now}, nil
}

// shuffled returns the replica addresses in a fresh random order, so dials
// spread over the replicas and none is always tried first.
func (g *gatewayReplicas) shuffled(ctx context.Context) []string {
	addresses := g.current(ctx)
	order := make([]string, len(addresses))
	copy(order, addresses)
	rand.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
	return order
}

func (g *gatewayReplicas) current(ctx context.Context) []string {
	g.mu.Lock()
	fresh := !g.fetchedAt.IsZero() && g.now().Sub(g.fetchedAt) < g.refresh
	if fresh || g.refreshing {
		addresses := g.addresses
		g.mu.Unlock()
		return addresses
	}
	g.refreshing = true
	g.mu.Unlock()

	lookupCtx, cancel := context.WithTimeout(ctx, g.refresh)
	hosts, err := g.lookup(lookupCtx, g.host)
	cancel()

	g.mu.Lock()
	defer g.mu.Unlock()
	g.refreshing, g.fetchedAt = false, g.now()
	if err == nil && len(hosts) > 0 {
		addresses := make([]string, 0, len(hosts))
		for _, host := range hosts {
			addresses = append(addresses, net.JoinHostPort(host, g.port))
		}
		g.addresses = addresses
	}
	return g.addresses
}
