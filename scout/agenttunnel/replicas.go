// replicas.go counts the ready gateway replicas: the addresses of the
// headless Service (ready Pods only), looked up every few seconds. The count
// is what the replica announces to agents, which keep a connection to as many
// distinct replicas. A failed or empty lookup keeps the last count: a DNS blip
// must not make agents drop connections. A change is announced to every
// connected agent.
package agenttunnel

import (
	"context"
	"net"
	"sync/atomic"
	"time"
)

const replicasRefresh = 5 * time.Second

type replicaCount struct {
	host     string // empty: one replica, nothing to look up
	lookup   func(ctx context.Context, host string) ([]string, error)
	value    atomic.Int32
	onChange func()
}

func newReplicaCount(address string, onChange func()) *replicaCount {
	count := &replicaCount{lookup: net.DefaultResolver.LookupHost, onChange: onChange}
	if address != "" {
		count.host, _, _ = net.SplitHostPort(address) // validated by the config
	}
	count.value.Store(1)
	return count
}

func (r *replicaCount) current() int { return int(r.value.Load()) }

// run refreshes the count until ctx ends.
func (r *replicaCount) run(ctx context.Context) {
	if r.host == "" {
		return
	}
	ticker := time.NewTicker(replicasRefresh)
	defer ticker.Stop()
	for {
		r.refresh(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (r *replicaCount) refresh(ctx context.Context) {
	lookupCtx, cancel := context.WithTimeout(ctx, replicasRefresh)
	hosts, err := r.lookup(lookupCtx, r.host)
	cancel()
	if err != nil || len(hosts) == 0 {
		return
	}
	unique := make(map[string]struct{}, len(hosts))
	for _, host := range hosts {
		unique[host] = struct{}{}
	}
	count := int32(min(len(unique), 1<<15)) //nolint:gosec // bounded
	if r.value.Swap(count) != count && r.onChange != nil {
		r.onChange()
	}
}
