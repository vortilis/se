// metrics.go fills the core's operational metrics with what only the hub
// knows:
//   - cluster names on every process: a refresher builds the id → name map the
//     UI shows (catalog.ResolveMembers over the kubeconfig clusters and the
//     agent registrations, the catalog's own naming rule) once a minute, so a
//     follower — which has no catalog — labels its gRPC, Kubernetes API and
//     access log lines with names too;
//   - on the leader only, where the catalog and the session registry are
//     authoritative: scout_clusters from the catalog, the cluster size sampler
//     for the leadership epoch, scout_active_users, the seat limit and
//     whether the license the hub holds is not in force;
//   - on every replica: scout_sessions_active (its own session registry) and
//     sign-ins (oidc.Logins; GetSession runs on the leader);
//   - scout-pf ("pf" role label) reports none of these: it lists no clusters
//     (its own ClusterManager would count every direct cluster again) and has
//     no seats; only the names and its own gRPC and API series.
//
// The refresher also runs in scout-kube-proxy (kubeproxy_process.go), whose
// series are labeled with the same names.
package hub

import (
	"context"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	"vortilis.com/vorpilot/internal/enterprise/leadership"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/kubernetes"
	"vortilis.com/vorpilot/internal/observability/ops"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// clusterNamesRefresh is how often the name map is rebuilt: a rename reaches
// the labels within it.
const clusterNamesRefresh = time.Minute

// clusterSizeTimeout bounds one count of the size sampler.
const clusterSizeTimeout = 30 * time.Second

// agentKind is scout_clusters' kind of an agent cluster.
const agentKind = "agent"

// MetricsRoleLabel implements app.MetricsRoleLabeler: scout-pf is "pf".
func (i *instance) MetricsRoleLabel() string {
	if i.cfg != nil && i.cfg.ProcessRole == pfconfig.Role {
		return "pf"
	}
	return ""
}

// clusterNames is the id → name map of the refresher.
type clusterNames struct {
	mu    sync.RWMutex
	names map[string]string
}

func (n *clusterNames) name(id string) string {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.names[id]
}

// set replaces the map and forgets the Kubernetes API series nobody records
// any more: for a cluster that left or was renamed, its old name, and for a
// cluster named for the first time (or one that left), the id it was counted
// under before. Those series would otherwise stay for the life of the process.
func (n *clusterNames) set(members []*pbv1.Cluster) {
	names := make(map[string]string, len(members))
	for _, member := range members {
		names[member.GetId()] = member.GetName()
	}
	n.mu.Lock()
	old := n.names
	n.names = names
	n.mu.Unlock()
	for id, name := range names {
		if previous, known := old[id]; known && previous == name {
			continue
		}
		if previous := old[id]; previous != "" && previous != name {
			ops.ForgetClusterName(previous)
		}
		if id != name {
			ops.ForgetClusterName(id)
		}
	}
	for id, previous := range old {
		if _, still := names[id]; !still {
			ops.ForgetClusterName(previous)
			ops.ForgetClusterName(id)
		}
	}
}

// hubMetrics runs the refresher. Start once; Stop is idempotent. Both are
// nil-safe.
type hubMetrics struct {
	names        *clusterNames
	clusters     *kubernetes.ClusterManager
	registration registry.RegistrationSource
	log          *logpkg.Logger
	// listsClusters: the leader's catalog replaced scout_clusters' list.
	listsClusters bool

	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

// wireHubMetrics installs the namer, the leader's cluster list and size
// sampler and the hub's collectors. registrations is nil without agents: the
// kubeconfig clusters keep their ids (their names) then.
func wireHubMetrics(w wiring, registrations registry.RegistrationSource, sessions *oidc.SessionRegistry, sessionTTL time.Duration, license *licensingLicense) (*hubMetrics, error) {
	metrics := newNameRefresher(w.ClusterManager, registrations, w.Log)
	leases := w.LeaseManager
	if !w.Config.IsMainRole() {
		// scout-pf: no leader, no catalog. Its own ClusterManager would
		// report every direct cluster once more per pf replica, and its
		// session registry is not the one that holds the seats: it lists no
		// clusters and reports no users or seats.
		ops.SetClusterLister(func() []ops.ClusterState { return nil })
		metrics.listsClusters = true
		return metrics, nil
	}
	if w.Catalog != nil {
		ops.SetClusterLister(leaderClusterStates(w.Catalog, leases))
		metrics.listsClusters = true
		if leases != nil && w.Config.Metrics.Port > 0 {
			sampler := ops.NewClusterSizeSampler(w.Config.Metrics.ClusterSizeInterval, clusterSizeTimeout,
				catalogMemberIDs(w.Catalog), w.ClusterManager.CountResource, w.Log)
			leases.RunWhenLeader("cluster-size", sampler.Run)
		}
	}
	if w.Metrics != nil {
		collector := &hubCollector{sessions: sessions, sessionTTL: sessionTTL, license: license, leases: leases}
		for _, c := range []prometheus.Collector{collector, oidc.Logins} {
			if err := w.Metrics.Register(c); err != nil {
				return nil, err
			}
		}
	}
	return metrics, nil
}

// newNameRefresher installs the namer when there are agent registrations to
// name (without them the kubeconfig clusters keep their ids, which are their
// names); Start runs it.
func newNameRefresher(clusters *kubernetes.ClusterManager, registrations registry.RegistrationSource, log *logpkg.Logger) *hubMetrics {
	metrics := &hubMetrics{names: &clusterNames{}, clusters: clusters, registration: registrations, log: log}
	if registrations != nil {
		ops.SetClusterNamer(metrics.names.name)
	}
	return metrics
}

// leaderClusterStates lists the catalog's members on the leader; a follower
// lists none (its ClusterManager does not run the health checks, and a sum
// over replicas would count every cluster once per replica).
func leaderClusterStates(cat *catalog.Catalog, leases *leadership.LeaseManager) ops.ClusterLister {
	return func() []ops.ClusterState {
		if leases != nil && !leases.IsLeader() {
			return nil
		}
		members, err := cat.MemberStates()
		if err != nil {
			return nil
		}
		states := make([]ops.ClusterState, 0, len(members))
		for _, member := range members {
			kind := "direct"
			if member.Provider == pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE {
				kind = agentKind
			}
			states = append(states, ops.ClusterState{Kind: kind, Status: app.ClusterStatusLabel(member.Status.String())})
		}
		return states
	}
}

// catalogMemberIDs lists what the size sampler counts: every catalog member.
func catalogMemberIDs(cat *catalog.Catalog) func() []string {
	return func() []string {
		members, err := cat.MemberStates()
		if err != nil {
			return nil
		}
		ids := make([]string, 0, len(members))
		for _, member := range members {
			ids = append(ids, member.Key)
		}
		return ids
	}
}

// registrationSource is the agent registrations the names come from; nil
// (never a typed nil) without agents.
func registrationSource(remote remoteClusterDeps) registry.RegistrationSource {
	if remote.registryClient == nil {
		return nil
	}
	return remote.registryClient
}

// sessionTTL is the guard's session TTL; zero without a guard.
func (i *instance) sessionTTL() time.Duration {
	if i.auth == nil || i.auth.oidcCfg == nil {
		return 0
	}
	return i.auth.oidcCfg.SessionTTL
}

// Start rebuilds the names at once and then every clusterNamesRefresh.
func (m *hubMetrics) Start(ctx context.Context) {
	if m == nil || m.registration == nil {
		return
	}
	ctx, m.cancel = context.WithCancel(ctx)
	m.done = make(chan struct{})
	go func() {
		defer close(m.done)
		ticker := time.NewTicker(clusterNamesRefresh)
		defer ticker.Stop()
		for {
			m.refresh(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

// Stop ends the refresher and uninstalls the namer.
func (m *hubMetrics) Stop() {
	if m == nil {
		return
	}
	m.once.Do(func() {
		if m.cancel != nil {
			m.cancel()
			<-m.done
		}
		if m.registration != nil {
			ops.SetClusterNamer(nil)
		}
		if m.listsClusters {
			ops.SetClusterLister(nil)
		}
	})
}

// refresh rebuilds the map; on a failed listing the previous map stays.
func (m *hubMetrics) refresh(ctx context.Context) {
	listCtx, cancel := context.WithTimeout(ctx, clusterSizeTimeout)
	defer cancel()
	registrations, _, err := m.registration.ListRegistrations(listCtx, registrationsPageSize)
	if err != nil {
		m.log.TypedWithFields(logpkg.LogTypeMetrics, map[string]any{"error": err.Error()}).Debug("Cluster names not refreshed")
		return
	}
	var agents []catalog.AgentRecord
	for _, registration := range registrations {
		if record, err := catalog.AgentRecordFromRegistration(registration); err == nil {
			agents = append(agents, record)
		}
	}
	var direct []*pbv1.Cluster
	if m.clusters != nil {
		for _, cluster := range m.clusters.ListClusters() {
			direct = append(direct, kubernetes.DirectClusterProto(cluster))
		}
	}
	m.names.set(catalog.ResolveMembers(direct, agents))
}

var (
	activeUsersDesc = prometheus.NewDesc("scout_active_users",
		"Users holding a seat now, by the UI, a port-forward or kubectl, on the leader, which keeps the seats.", nil, nil)
	seatsLimitDesc = prometheus.NewDesc("scout_license_seats_limit",
		"Seats the hub allows now, by its license or free without one, on the leader; absent when unlimited.", nil, nil)
	licenseLostDesc = prometheus.NewDesc("scout_license_not_in_force",
		"1 while the hub holds a license that gives no seats (refused, over, out of contact, unreadable) and runs on the free ones, on the leader; else 0.", nil, nil)
	sessionsActiveDesc = prometheus.NewDesc("scout_sessions_active",
		"Entries of this replica's session registry: its open streams and, on the leader, the seats of recent sign-ins.", nil, nil)
)

// hubCollector reports the session registry when scraped.
type hubCollector struct {
	sessions   *oidc.SessionRegistry
	sessionTTL time.Duration
	license    *licensingLicense // nil = none built
	leases     *leadership.LeaseManager
}

func (c *hubCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- activeUsersDesc
	ch <- seatsLimitDesc
	ch <- licenseLostDesc
	ch <- sessionsActiveDesc
}

func (c *hubCollector) Collect(ch chan<- prometheus.Metric) {
	if c.sessions == nil {
		return
	}
	ch <- prometheus.MustNewConstMetric(sessionsActiveDesc, prometheus.GaugeValue, float64(c.sessions.Len()))
	if c.leases != nil && !c.leases.IsLeader() {
		return
	}
	ch <- prometheus.MustNewConstMetric(activeUsersDesc, prometheus.GaugeValue, float64(c.sessions.CountDistinctUsers(c.sessionTTL)))
	if limit := c.license.seats(); limit > 0 {
		ch <- prometheus.MustNewConstMetric(seatsLimitDesc, prometheus.GaugeValue, float64(limit))
	}
	lost := 0.0
	if c.license.lost() {
		lost = 1
	}
	ch <- prometheus.MustNewConstMetric(licenseLostDesc, prometheus.GaugeValue, lost)
}
