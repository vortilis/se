// live.go owns bounded replica-local agent connection records. It deliberately
// never persists net.Conn or changes durable registration membership.
package registry

import (
	"errors"
	"math"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	ErrLiveClusterLimit  = errors.New("live cluster limit reached")
	ErrLiveInstanceLimit = errors.New("live instance limit reached")
)

// LiveConnection describes one agent process connected to this gateway replica.
type LiveConnection struct {
	InstanceID  string
	ConnectedAt time.Time
	LastSeenAt  time.Time
}

// LiveClusterSnapshot is a copy safe for aggregation or diagnostics.
type LiveClusterSnapshot struct {
	ClusterID   string
	Connections []LiveConnection
}

// liveRegistryEntry counts the attached tunnel connections of one instance:
// while a certificate renewal hands one over, the current and the outgoing
// connection are both attached, and neither may remove the other's record.
// token tells apart a record re-created after the last handle let go, so a
// late Close of an older generation changes nothing.
type liveRegistryEntry struct {
	connection LiveConnection
	token      uint64
	refs       int
}

// LiveConnectionHandle releases one attached tunnel connection. A late
// teardown cannot erase a newer record that reused the same instance ID.
type LiveConnectionHandle struct {
	owner      *LiveRegistry
	clusterID  string
	instanceID string
	token      uint64
	once       sync.Once
}

func (h *LiveConnectionHandle) Close() {
	if h == nil || h.owner == nil {
		return
	}
	h.once.Do(func() { h.owner.release(h.clusterID, h.instanceID, h.token) })
}

// LiveRegistry is a bounded, concurrency-safe replica-local connection set.
type LiveRegistry struct {
	mu                     sync.RWMutex
	clusters               map[string]map[string]liveRegistryEntry
	maxClusters            int
	maxInstancesPerCluster int
	nextToken              uint64
}

// NewLiveRegistry constructs a registry with hard memory bounds.
func NewLiveRegistry(maxClusters, maxInstancesPerCluster int) (*LiveRegistry, error) {
	if maxClusters <= 0 || maxInstancesPerCluster <= 0 {
		return nil, errors.New("live registry bounds must be positive")
	}
	return &LiveRegistry{
		clusters:               make(map[string]map[string]liveRegistryEntry),
		maxClusters:            maxClusters,
		maxInstancesPerCluster: maxInstancesPerCluster,
	}, nil
}

// Attach records one more admitted tunnel connection of the instance and
// returns the handle that releases it. The record lives while any handle of
// it is open; ConnectedAt is the first connection's.
func (r *LiveRegistry) Attach(clusterID, instanceID string, observedAt time.Time) (*LiveConnectionHandle, error) {
	clusterID = strings.TrimSpace(clusterID)
	instanceID = strings.TrimSpace(instanceID)
	if clusterID == "" || instanceID == "" || observedAt.IsZero() {
		return nil, errors.New("cluster ID, instance ID, and observed time are required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	instances, exists := r.clusters[clusterID]
	if !exists {
		if len(r.clusters) >= r.maxClusters {
			return nil, ErrLiveClusterLimit
		}
		instances = make(map[string]liveRegistryEntry)
		r.clusters[clusterID] = instances
	}
	entry, connected := instances[instanceID]
	if connected && entry.refs > 0 {
		entry.refs++
		entry.connection.LastSeenAt = observedAt
		instances[instanceID] = entry
		return &LiveConnectionHandle{owner: r, clusterID: clusterID, instanceID: instanceID, token: entry.token}, nil
	}
	if !connected && len(instances) >= r.maxInstancesPerCluster {
		if !exists && len(instances) == 0 {
			delete(r.clusters, clusterID)
		}
		return nil, ErrLiveInstanceLimit
	}
	if r.nextToken == math.MaxUint64 {
		if !exists && len(instances) == 0 {
			delete(r.clusters, clusterID)
		}
		return nil, errors.New("live connection token space exhausted")
	}
	r.nextToken++
	instances[instanceID] = liveRegistryEntry{
		connection: LiveConnection{InstanceID: instanceID, ConnectedAt: observedAt, LastSeenAt: observedAt},
		token:      r.nextToken,
		refs:       1,
	}
	return &LiveConnectionHandle{owner: r, clusterID: clusterID, instanceID: instanceID, token: r.nextToken}, nil
}

// HasCluster reports whether any instance of the cluster holds an admitted
// tunnel connection to this replica.
func (r *LiveRegistry) HasCluster(clusterID string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.clusters[clusterID]) > 0
}

// release drops one handle of the record of token; the record goes with its
// last handle.
func (r *LiveRegistry) release(clusterID, instanceID string, token uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	instances := r.clusters[clusterID]
	entry, ok := instances[instanceID]
	if !ok || entry.token != token {
		return
	}
	if entry.refs > 1 {
		entry.refs--
		instances[instanceID] = entry
		return
	}
	delete(instances, instanceID)
	if len(instances) == 0 {
		delete(r.clusters, clusterID)
	}
}

// Snapshot returns a deterministic deep copy.
func (r *LiveRegistry) Snapshot() []LiveClusterSnapshot {
	r.mu.RLock()
	result := make([]LiveClusterSnapshot, 0, len(r.clusters))
	for clusterID, instances := range r.clusters {
		connections := make([]LiveConnection, 0, len(instances))
		for _, entry := range instances {
			connections = append(connections, entry.connection)
		}
		sort.Slice(connections, func(i, j int) bool { return connections[i].InstanceID < connections[j].InstanceID })
		result = append(result, LiveClusterSnapshot{ClusterID: clusterID, Connections: connections})
	}
	r.mu.RUnlock()
	sort.Slice(result, func(i, j int) bool { return result[i].ClusterID < result[j].ClusterID })
	return result
}
