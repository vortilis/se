// Package catalog is the leader-owned unified cluster catalog.
//
// It merges exactly one source per provider — DIRECT (kubeconfig, an adapter
// over kubernetes.ClusterManager) and AGENT (the gateway registry) — into one
// keyed view and serves it to ListClusters / GetCluster / WatchClusters through
// a per-session Viewer. Every VorPilot Server inside a cluster runs it, with
// agents or without; a Scout without it keeps the ClusterManager path.
//
// Model:
//   - A source feeds Entries through a Sink: Replace (full snapshot, removals =
//     old minus new, marks the source ready), Upsert, Remove, Progress.
//   - The core resolves the CANONICAL view (admin-complete): direct records as
//     published by kubernetes.DirectClusterProto, agent records built from a
//     whitelisted AgentRecord, the naming rule and the key-collision rule
//     (a kubeconfig context literally equal to rc-<uuid> wins; the agent hides).
//   - Every mutation is diffed into canonical changes {key, old, new}; each
//     subscriber translates them through its Viewer, so visibility transitions
//     become ADDED/REMOVED for one viewer and MODIFIED for another.
//   - Lifetime is one leadership epoch: Run(ctx) starts from an empty view and
//     ends every subscriber when ctx is cancelled. Outside Run the catalog
//     reports ErrNotRunning (the service maps it to Unavailable).
//   - The visibility policy is the exception: SetPolicy keeps
//     it at the catalog level, so it survives epochs; a policy change sends
//     personal ADDED / REMOVED without touching the canonical view.
//
// Files:
//   - catalog.go: Catalog, Options, Run (epoch lifecycle), List/Get/Subscribe
//   - readiness.go: per-epoch readiness deadline and viewer-scoped waiting
//   - source.go: Source / Sink contract and the per-source sink
//   - entry.go: Entry model, registry → public mapping (whitelist)
//   - resolve.go: canonical view resolution (naming rule, key collision)
//   - diff.go: canonical changes, change types, per-viewer translation
//   - subscription.go: bounded delta fan-out, lossy progress/heartbeat
//   - visibility.go: the per-session Viewer seam (Check / Sees / SeesProvider
//     / Admin), AdminOnlyAgents for catalogs without a policy store
//   - policy_viewer.go: the policy viewer — identity decided against the
//     catalog's current visibility policy snapshot (atomic, no Catalog.mu)
//   - policy.go: SetPolicy (catalog-level snapshot surviving epochs, personal
//     ADDED / REMOVED straight into the delta buffers), the policy readiness
//     wait and the VALIDATION_PROGRESS gate
//   - admin_members.go: AdminMembers, the admin-complete member set and the
//     "both sources reported" flag of the visibility admin API
//   - kubeconfig_source.go: the ClusterManager adapter (lossless via resync)
//   - registry_source.go: the gateway registry consumer (WatchRegistrations
//     from the empty cursor, change mapping, provider=AGENT filter, reopen)
//   - registry_source_snapshot.go: chunked snapshot assembly and its
//     protocol checks (chunk_index continuity, one resource_version)
//   - registry_source_backoff.go: capped, jittered reconnect backoff
//   - errors.go: sentinels and their gRPC status mapping
//   - discovery.go: the discovery seam of agent members — per-epoch tracker
//     (phase + generation per member), OpenDiscovery and the per-stream
//     DiscoveryWatch that follows the member's phase
//   - discovery_populator.go: the leader-side discovery populator (bounded
//     parallelism, single-flight fill, retry while watched, removal after
//     the streams detached, cleanup at the end of the epoch)
//   - health_monitor.go, health_probe.go, health_classify.go, health_policy.go,
//     health_catalog.go: the leader's health checks of agent clusters — when,
//     over the network, what the answer means, when a status changes, and the
//     way into the view
//   - tunnel_replicas.go: the census of the agents' tunnels over the gateway's
//     replicas
package catalog
