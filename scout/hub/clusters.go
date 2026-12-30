// clusters.go serves the core's ClusterService and DiscoveryService from the
// leader-owned cluster catalog through their hooks.
//
// HOOKS. clusterHooks implements service.ClusterSource (with the catalog:
// ListClusters / GetCluster / WatchClusters), service.ClusterScope (with the
// catalog or agent enrollment: ProbeCluster / ForceRevalidate) and
// service.DiscoveryHook (with the catalog: WatchKubernetesApiDiscovery).
// buildRemoteClusterDeps attaches them.
//
// VISIBILITY. Every catalog read carries the session's catalog.Viewer: with a
// policy store the viewer decides by the session's verified
// groups against the catalog's policy snapshot (catalog.PolicyVisibility),
// otherwise agent records are for OIDC admins only (catalog.AdminOnlyAgents).
// The same viewer scopes ProbeCluster / ForceRevalidate of kubeconfig contexts:
// an invisible context answers exactly like an absent one, "policy not
// loaded" is Unavailable and is checked before invisibility. Aggregates never
// count agent records, and ForceRevalidate.clusters_count counts only the
// kubeconfig clusters the caller sees.
//
// AGENT KEYS. With enrollment, an rc-* key that is not a kubeconfig context
// gets a syntactic answer (UNKNOWN / not triggered) instead of NotFound,
// without revealing whether that agent exists; on the leader, an ACTIVE agent
// the viewer sees is checked by the catalog's health monitor.
//
// CODES. Catalog errors go through catalog.ToStatus: not running in this epoch
// or policy not loaded → Unavailable, subscriber overflow → ResourceExhausted,
// not found → NotFound (GetCluster: the core's own NotFound text).
package hub

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/clusteraccess"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	"vortilis.com/vorpilot/internal/kubernetes"
	"vortilis.com/vorpilot/internal/service"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// clusterHooks is the catalog behind the core's cluster and discovery hooks.
// catalog and visibility are nil where no catalog runs (enrollment on a
// consumer role or outside a cluster): only the rc-* answer applies there.
// discovery is the service the hooks serve agent members on (nil: discovery
// is not attached).
type clusterHooks struct {
	catalog    *catalog.Catalog
	visibility catalog.Visibility
	agentKeys  bool
	clusters   kubeconfigClusters
	discovery  *service.DiscoveryService
	log        *logpkg.Logger
}

// kubeconfigClusters is the part of ClusterManager DirectCount reads.
type kubeconfigClusters interface {
	ListClusters() []*kubernetes.Cluster
}

var (
	_ service.ClusterSource = (*clusterHooks)(nil)
	_ service.ClusterScope  = (*clusterHooks)(nil)
	_ service.DiscoveryHook = (*clusterHooks)(nil)
)

// attach installs the hooks before the server serves: the scope always (the
// rc-* answer on every replica), the source and the discovery hook only with a
// catalog (the leader-owned list).
func (h *clusterHooks) attach(clusterService *service.ClusterService) {
	if h.catalog != nil {
		clusterService.SetClusterSource(h)
		if h.discovery != nil {
			h.discovery.SetDiscoveryHook(h)
		}
	}
	clusterService.SetClusterScope(h)
}

// viewer is the session's catalog viewer; without a visibility (never set
// that way with a catalog) it fails closed: nobody is an admin.
func (h *clusterHooks) viewer(ctx context.Context) catalog.Viewer {
	if h.visibility == nil {
		return catalog.AdminOnlyAgents(false)
	}
	return h.visibility(ctx)
}

// List implements service.ClusterSource.
func (h *clusterHooks) List(ctx context.Context) (*pbv1.ListClustersResponse, error) {
	response, err := h.catalog.List(ctx, h.viewer(ctx))
	if err != nil {
		return nil, catalog.ToStatus(err)
	}
	return response, nil
}

// Get implements service.ClusterSource. An admin read of an agent key before
// the registry snapshot arrived waits at most for the rest of the epoch
// deadline (below the Envoy route timeout), then answers from the actual view.
func (h *clusterHooks) Get(ctx context.Context, key string) (*pbv1.ClusterInfo, error) {
	info, err := h.catalog.Get(ctx, h.viewer(ctx), key)
	if errors.Is(err, catalog.ErrNotFound) {
		return nil, service.ErrClusterNotFound
	}
	if err != nil {
		return nil, catalog.ToStatus(err)
	}
	return info, nil
}

// Subscribe implements service.ClusterSource: the viewer's snapshot, then
// every delta, the lossy progress and a heartbeat per tick. The subscription
// ends with overflow (ResourceExhausted) or the end of the epoch
// (Unavailable: the client re-reads ListClusters on the new leader).
func (h *clusterHooks) Subscribe(ctx context.Context) (service.ClusterSubscription, []*pbv1.Cluster, error) {
	subscription, snapshot, err := h.catalog.Subscribe(ctx, h.viewer(ctx))
	if err != nil {
		return nil, nil, catalog.ToStatus(err)
	}
	return catalogSubscription{subscription}, snapshot, nil
}

// catalogSubscription maps the end of a catalog subscription to its status.
type catalogSubscription struct{ *catalog.Subscription }

func (s catalogSubscription) Next(ctx context.Context, heartbeat <-chan time.Time) (*pbv1.ClusterUpdate, error) {
	update, err := s.Subscription.Next(ctx, heartbeat)
	if err != nil {
		return nil, catalog.ToStatus(err)
	}
	return update, nil
}

// DirectVisible implements service.ClusterScope. Without a catalog every
// context is visible (no policy exists there).
func (h *clusterHooks) DirectVisible(ctx context.Context, key string) (bool, error) {
	if h.visibility == nil {
		return true, nil
	}
	err := h.viewer(ctx).Check(catalog.Member{Key: key, Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT})
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, clusteraccess.ErrVisibilityNotLoaded):
		return false, catalog.ToStatus(err)
	default:
		return false, nil
	}
}

// DirectCount implements service.ClusterScope: the number of kubeconfig
// clusters the caller sees. A caller who sees them all (no catalog, admin,
// AdminOnlyAgents, default policy) keeps ClusterManager's own count.
func (h *clusterHooks) DirectCount(ctx context.Context) (func(int) int, error) {
	unchanged := func(count int) int { return count }
	if h.visibility == nil {
		return unchanged, nil
	}
	viewer := h.viewer(ctx)
	if viewer.Admin() {
		return unchanged, nil
	}
	clusters := h.clusters.ListClusters()
	visible := 0
	for _, cluster := range clusters {
		err := viewer.Check(catalog.Member{Key: cluster.Context, Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT})
		if errors.Is(err, clusteraccess.ErrVisibilityNotLoaded) {
			return nil, catalog.ToStatus(err)
		}
		if err == nil {
			visible++
		}
	}
	if visible == len(clusters) {
		return unchanged, nil
	}
	return func(int) int { return visible }, nil
}

// isAgentKey reports whether a name missing from kubeconfig gets the agent
// answer; the core asks only after its kubeconfig lookup, so a direct context
// literally named rc-* stays an ordinary direct cluster.
func (h *clusterHooks) isAgentKey(key string) bool {
	return h.agentKeys && catalog.IsAgentKey(key)
}

// ProbeUnknownKey implements service.ClusterScope: UNKNOWN with an empty
// error_message (old web clients rely on it to leave the probing state), or
// the health of an ACTIVE agent the viewer sees on the leader.
func (h *clusterHooks) ProbeUnknownKey(ctx context.Context, key string) (*pbv1.ProbeClusterResponse, bool) {
	if !h.isAgentKey(key) {
		return nil, false
	}
	if h.catalog != nil && h.visibility != nil {
		if probe, ok := h.catalog.ProbeAgent(ctx, h.viewer(ctx), key); ok {
			return &pbv1.ProbeClusterResponse{Status: probe.Status, ErrorMessage: probe.ErrorMessage}, true
		}
	}
	return &pbv1.ProbeClusterResponse{Status: pbv1.ClusterStatus_CLUSTER_STATUS_UNKNOWN}, true
}

// RevalidateUnknownKey implements service.ClusterScope: a health check of an
// agent key the viewer sees, or the syntactic not-triggered answer.
func (h *clusterHooks) RevalidateUnknownKey(ctx context.Context, key string) (bool, bool) {
	if !h.isAgentKey(key) {
		return false, false
	}
	if h.catalog == nil || h.visibility == nil {
		return false, true
	}
	return h.catalog.TriggerAgentHealth(h.viewer(ctx), key), true
}

// RevalidateAll implements service.ClusterScope: a health check of every
// agent the caller sees; agents never enter clusters_count.
func (h *clusterHooks) RevalidateAll(ctx context.Context) {
	if h.catalog == nil || h.visibility == nil {
		return
	}
	if scheduled := h.catalog.TriggerAllAgentHealth(h.viewer(ctx)); scheduled > 0 {
		h.log.TypedWithContext(ctx, logpkg.LogTypeGRPC).WithField("agent_clusters", scheduled).
			Info("ForceRevalidate: agent cluster health checks scheduled")
	}
}

// ServeDiscovery implements service.DiscoveryHook: kubeconfig contexts the
// caller sees go back to the core's cache path, visible agent members follow
// their catalog phase (serveAgentDiscovery), unknown keys and members hidden
// from the session are NotFound, rc-* before the agent members are loaded is
// Unavailable, and so is any key for a non-admin while the visibility policy
// is not loaded.
func (h *clusterHooks) ServeDiscovery(stream pbv1.DiscoveryService_WatchKubernetesApiDiscoveryServer, clusterID string) (bool, error) {
	ctx := stream.Context()
	watch, err := h.catalog.OpenDiscovery(ctx, h.viewer(ctx), clusterID)
	if err != nil {
		h.log.TypedWithFields(logpkg.LogTypeGRPC, map[string]any{
			"cluster_id": clusterID, "error": err.Error(),
		}).Info("WatchKubernetesApiDiscovery rejected by the cluster catalog")
		return true, catalog.ToStatus(err)
	}
	if watch == nil {
		return false, nil
	}
	return true, h.serveAgentDiscovery(ctx, stream, clusterID, watch)
}

// serveAgentDiscovery serves the discovery stream of an agent member: the
// stream follows the member's catalog phase without the client re-subscribing.
//   - ACTIVE and filled: snapshots from the member's cache (initial + every
//     notifier update), exactly like a kubeconfig cluster;
//   - ACTIVE, not filled yet: nothing but heartbeats until the populator
//     filled the cache, then the snapshot in the same stream;
//   - PENDING / REVOKED / ERROR: one empty snapshot, then heartbeats — the
//     stream stays open and picks up the next activation;
//   - REMOVED: NotFound; end of the leadership epoch: Unavailable.
//
// On every phase change the stream first Detaches (Unsubscribes from the cache
// notifier) — the reaction the populator waits for before removing the cache —
// and only then sends, outside the catalog. A closed notifier (cache removed
// under the stream) is re-evaluated, never answered with OK.
func (h *clusterHooks) serveAgentDiscovery(
	ctx context.Context,
	stream pbv1.DiscoveryService_WatchKubernetesApiDiscoveryServer,
	clusterID string,
	watch *catalog.DiscoveryWatch,
) error {
	defer watch.Close()
	heartbeat := time.NewTicker(h.discovery.HeartbeatInterval())
	defer heartbeat.Stop()

	emptySent := false
	for {
		attachment := watch.Attach()
		switch attachment.State {
		case catalog.DiscoveryEnded:
			return status.Errorf(codes.Unavailable, "cluster catalog epoch ended for cluster %s", clusterID)
		case catalog.DiscoveryRemoved:
			return status.Errorf(codes.NotFound, "cluster %q not found", clusterID)
		case catalog.DiscoveryAttached:
			emptySent = false
			if done, err := h.followAgentCache(ctx, stream, clusterID, watch, attachment, heartbeat.C); done {
				return err
			}
			continue
		case catalog.DiscoveryInactive:
			if !emptySent {
				if err := h.sendEmptySnapshot(stream, clusterID); err != nil {
					return err
				}
				emptySent = true
			}
		case catalog.DiscoveryPopulating:
		}
		if done, err := h.awaitAgentChange(ctx, stream, clusterID, attachment.Changed, heartbeat.C); done {
			return err
		}
	}
}

// followAgentCache streams one attachment. done=false: the attachment went
// stale (phase change, cache removed) and was detached; the caller re-attaches.
func (h *clusterHooks) followAgentCache(
	ctx context.Context,
	stream pbv1.DiscoveryService_WatchKubernetesApiDiscoveryServer,
	clusterID string,
	watch *catalog.DiscoveryWatch,
	attachment catalog.DiscoveryAttachment,
	heartbeat <-chan time.Time,
) (bool, error) {
	if done, err := h.discovery.SendDiscoverySnapshot(ctx, stream, attachment.Cache, clusterID); done {
		return true, err
	}
	changed := attachment.Changed
	for {
		select {
		case _, ok := <-attachment.Notify:
			if !ok {
				watch.Detach()
				return false, nil
			}
			if done, err := h.discovery.SendDiscoverySnapshot(ctx, stream, attachment.Cache, clusterID); done {
				return true, err
			}
		case <-changed:
			valid, next := watch.Current()
			if !valid {
				watch.Detach()
				return false, nil
			}
			changed = next
		case <-heartbeat:
			if err := h.discovery.SendDiscoveryHeartbeat(stream, clusterID); err != nil {
				return true, err
			}
		case <-ctx.Done():
			return true, nil
		}
	}
}

// awaitAgentChange sends heartbeats until the member changes (done=false) or
// the stream ends (done=true).
func (h *clusterHooks) awaitAgentChange(
	ctx context.Context,
	stream pbv1.DiscoveryService_WatchKubernetesApiDiscoveryServer,
	clusterID string,
	changed <-chan struct{},
	heartbeat <-chan time.Time,
) (bool, error) {
	for {
		select {
		case <-changed:
			return false, nil
		case <-heartbeat:
			if err := h.discovery.SendDiscoveryHeartbeat(stream, clusterID); err != nil {
				return true, err
			}
		case <-ctx.Done():
			return true, nil
		}
	}
}

// sendEmptySnapshot tells the client the member has no discovery right now
// (not ACTIVE); it is a data snapshot, not a heartbeat.
func (h *clusterHooks) sendEmptySnapshot(
	stream pbv1.DiscoveryService_WatchKubernetesApiDiscoveryServer,
	clusterID string,
) error {
	if err := stream.Send(&pbv1.ApiDiscoverySnapshot{ClusterId: clusterID}); err != nil {
		h.log.TypedWithFields(logpkg.LogTypeGRPC, map[string]any{
			"cluster_id": clusterID, "error": err.Error(),
		}).Warn("Failed to send empty API discovery snapshot")
		return err
	}
	return nil
}
