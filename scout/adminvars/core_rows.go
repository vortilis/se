// core_rows.go lists the core's hub Scout settings the Admins area shows, with
// a plain-language description of each, read from the core's loaded config.
// Only variables the hub process reads belong here; the other processes of the
// hub are out of scope.
// How a variable is set through a chart is kept with the frontend that shows
// it, not here. The rows of the sections the extension loads itself live with
// those sections, in a core group or in groups of their own (Merge).
package adminvars

import (
	"time"

	"vortilis.com/vorpilot/internal/config"
)

// Groups of the core's shown variables, in display order.
const (
	GroupAccessScope = "Access scope"
	GroupAccess      = "Access and sign-in"
	GroupMemory      = "Memory and caches"
	GroupLists       = "Lists and updates"
	GroupClusters    = "Clusters"
	GroupSessions    = "Sessions, port-forward and files"
	GroupLogs        = "Logs and metrics"
)

// coreGroups are the core's groups in display order. A merged row may bring a
// group of its own, never one that differs from these only in case.
var coreGroups = []string{
	GroupAccessScope, GroupAccess, GroupMemory, GroupLists, GroupClusters,
	GroupSessions, GroupLogs,
}

// Core resolves every core row against env (the environment the core loaded
// cfg from), with defaults the result of config.Defaults (nil when the
// defaults do not validate: DefaultValue is then empty).
func Core(env config.EnvSource, cfg, defaults *config.Config) []Row {
	out := make([]Row, 0, len(coreVars))
	for _, v := range coreVars {
		defaultValue := ""
		if defaults != nil {
			defaultValue = v.Value(defaults)
		}
		out = append(out, v.resolve(env, v.Value(cfg), defaultValue))
	}
	return out
}

var coreVars = []Var{
	// Access scope: the limits a namespace-limited user runs into.
	{
		Name: "SCOUT_ACCESS_SCOPE_MAX_NAMESPACES", Group: GroupAccessScope, Important: true, Kind: Int,
		Description: "How many namespaces an \"All namespaces\" list shows for a user who can read only some namespaces. " +
			"Each namespace is a separate watch on the hub, about 0.2 MiB per namespace for each open list. " +
			"If a group may read these resources in every namespace anyway, a cluster-wide binding serves it from a single watch.",
		Value: intValue(func(c *config.Config) int { return c.Lifecycle.AccessScope.MaxNamespaces }),
	},
	{
		Name: "SCOUT_ACCESS_SCOPE_MAX_CANDIDATES", Group: GroupAccessScope, Important: true, Kind: Int,
		Description: "How many namespaces the hub checks when it works out which ones a user may read: those with bindings for the user's groups, " +
			"and as many again for bindings that name the user. Namespaces past the limit are not checked, so the user does not see them; " +
			"an admin is told so in the namespace selector.",
		Value: intValue(func(c *config.Config) int { return c.Lifecycle.AccessScope.MaxCandidates }),
	},
	{
		Name: "SCOUT_ACCESS_SCOPE_REFRESH_TTL", Group: GroupAccessScope, Important: true, Kind: Duration,
		Description: "How long the hub reuses a user's list of readable namespaces before it checks the permissions again. " +
			"A change of the user's bindings and the \"Refresh access\" button check again at once.",
		Value: durationValue(func(c *config.Config) time.Duration { return c.Lifecycle.AccessScope.RefreshTTL }),
	},

	// Access and sign-in. The OIDC guard's rows (admin and viewer groups,
	// claims, seat TTL) come from oidcconfig and impersonation's (informer
	// identity, group prefix) from impersonationconfig, after these.
	{
		Name: "SCOUT_AUTH_CONCURRENCY_LIMIT", Group: GroupAccess, Kind: Int,
		Description: "How many permission checks the hub runs at a time while it works out what a user may see. It also caps how fast those checks go: 10 requests per second for each.",
		Value:       intValue(func(c *config.Config) int { return c.Lifecycle.Auth.ConcurrencyLimit }),
	},
	{
		Name: "SCOUT_AUTH_SINGLE_TIMEOUT", Group: GroupAccess, Kind: Duration,
		Description: "How long the hub waits for the permission check of one namespace.",
		Value:       durationValue(func(c *config.Config) time.Duration { return c.Lifecycle.Auth.SingleTimeout }),
	},

	// Memory and caches.
	{
		Name: "SCOUT_INFORMER_TTL", Group: GroupMemory, Kind: Duration,
		Description: "How long the hub keeps watching a list after the last user closed it. Coming back within this time is instant; a longer time holds more memory.",
		Value:       durationValue(func(c *config.Config) time.Duration { return c.Lifecycle.InformerPool.TTL }),
	},
	{
		Name: "SCOUT_INFORMER_OBJECT_TTL", Group: GroupMemory, Kind: Duration,
		Description: "How long the hub keeps watching one open object, such as a detail page, after the last user closed it. Kept short, because each one holds its own connection to the cluster.",
		Value:       durationValue(func(c *config.Config) time.Duration { return c.Lifecycle.InformerPool.ObjectTTL }),
	},
	{
		Name: "SCOUT_INFORMER_COMPACT_CACHE", Group: GroupMemory, Kind: Bool,
		Description: "Keeps watched objects in a compact form that takes much less memory. Turn it off only to rule it out while looking into a problem.",
		Value:       boolValue(func(c *config.Config) bool { return c.Lifecycle.InformerPool.CompactCache }),
	},
	{
		Name: "SCOUT_AGGREGATOR_TTL", Group: GroupMemory, Kind: Duration,
		Description: "How long the hub keeps collecting metrics for a namespace or a workload after the last user stopped looking at them.",
		Value:       durationValue(func(c *config.Config) time.Duration { return c.Lifecycle.AggregatorPool.TTL }),
	},
	{
		Name: "SCOUT_CLIENT_MAX_PER_CLUSTER", Group: GroupMemory, Kind: Int,
		Description: "How many API clients the hub keeps for one cluster. Users who reach a cluster under different identities use separate clients.",
		Value:       intValue(func(c *config.Config) int { return c.Lifecycle.ClientPool.MaxClientsPerCluster }),
	},

	// Lists and updates.
	{
		Name: "SCOUT_SUBSCRIPTION_BUFFER_SIZE", Group: GroupLists, Kind: Int,
		Description: "How many changes of one open list may wait to be sent to the browser.",
		Value:       intValue(func(c *config.Config) int { return c.Lifecycle.Subscription.BufferSize }),
	},
	{
		Name: "SCOUT_SUBSCRIPTION_EVENT_BUFFER_SIZE", Group: GroupLists, Kind: Int,
		Description: "How many changes from a cluster may wait before they are handed out to the open lists.",
		Value:       intValue(func(c *config.Config) int { return c.Lifecycle.Subscription.EventBufferSize }),
	},
	{
		Name: "SCOUT_SUBSCRIPTION_REPAIR_INTERVAL", Group: GroupLists, Kind: Duration,
		Description: "How often the hub compares an open list with the cluster and sends what the browser missed. 0 means only after a change was lost.",
		Value:       durationValue(func(c *config.Config) time.Duration { return c.Lifecycle.SubscriptionRepair.Interval }),
	},
	{
		Name: "SCOUT_BULK_SYNC_CHUNK_SIZE", Group: GroupLists, Kind: Int,
		Description: "How many objects go to the browser in one message when a list opens.",
		Value:       intValue(func(c *config.Config) int { return c.Lifecycle.BulkSync.ChunkSize }),
	},
	{
		Name: "SCOUT_BULK_SYNC_MAX_CHUNKS", Group: GroupLists, Kind: Int,
		Description: "How many of those messages one list may take when it opens. With SCOUT_BULK_SYNC_CHUNK_SIZE it caps how many objects a list shows.",
		Value:       intValue(func(c *config.Config) int { return c.Lifecycle.BulkSync.MaxChunks }),
	},

	// Clusters. The extension's sections add rows after the last of this group.
	{
		Name: "SCOUT_CLUSTER_VALIDATION_INTERVAL", Group: GroupClusters, Kind: Duration,
		Description: "How often the hub checks in the background that each cluster still answers.",
		Value:       durationValue(func(c *config.Config) time.Duration { return c.Lifecycle.ClusterManager.ValidationInterval }),
	},
	{
		Name: "SCOUT_CLUSTER_VALIDATION_TIMEOUT", Group: GroupClusters, Kind: Duration,
		Description: "How long the background check of one cluster may take before the cluster counts as not answering.",
		Value:       durationValue(func(c *config.Config) time.Duration { return c.Lifecycle.ClusterManager.ValidationTimeout }),
	},
	{
		Name: "SCOUT_DISCOVERY_TIMEOUT", Group: GroupClusters, Kind: Duration,
		Description: "How long the hub waits for a cluster to list its resource types.",
		Value:       durationValue(func(c *config.Config) time.Duration { return c.Lifecycle.ClusterManager.DiscoveryTimeout }),
	},
	{
		Name: "SCOUT_BULK_ACTION_WORKERS", Group: GroupClusters, Kind: Int,
		Description: "How many resources one bulk action (scale, restart, image, env, label, delete) changes at once in one namespace and kind. The web UI runs up to three namespaces or kinds of a selection at a time.",
		Value:       intValue(func(c *config.Config) int { return c.Lifecycle.BulkAction.Workers }),
	},
	{
		Name: "SCOUT_BULK_ACTION_QPS", Group: GroupClusters, Kind: Int,
		Description: "How many requests per second a bulk action may send to its cluster for one namespace and kind, once its burst is spent.",
		Value:       intValue(func(c *config.Config) int { return c.Lifecycle.BulkAction.QPS }),
	},
	{
		Name: "SCOUT_BULK_ACTION_BURST", Group: GroupClusters, Kind: Int,
		Description: "How many requests a bulk action may send back to back for one namespace and kind before SCOUT_BULK_ACTION_QPS paces it. Never below that rate.",
		Value:       intValue(func(c *config.Config) int { return c.Lifecycle.BulkAction.Burst }),
	},
	{
		Name: "SCOUT_HELM_OPERATION_TIMEOUT", Group: GroupClusters, Kind: Duration,
		Description: "How long one Helm rollback, redeploy, uninstall or values change may take, waiting for the resources included.",
		Value:       durationValue(func(c *config.Config) time.Duration { return c.Lifecycle.Helm.OperationTimeout }),
	},
	{
		Name: "SCOUT_HELM_SOURCE_TIMEOUT", Group: GroupClusters, Kind: Duration,
		Description: "How long one request to a chart repository or registry may take.",
		Value:       durationValue(func(c *config.Config) time.Duration { return c.Lifecycle.Helm.SourceTimeout }),
	},
	{
		Name: "SCOUT_HELM_INDEX_TTL", Group: GroupClusters, Kind: Duration,
		Description: "How long the hub keeps a chart repository's index before reading it again.",
		Value:       durationValue(func(c *config.Config) time.Duration { return c.Lifecycle.Helm.IndexTTL }),
	},
	{
		Name: "SCOUT_HELM_INDEX_CACHE_MIB", Group: GroupClusters, Kind: Int,
		Description: "How much the kept chart repository indexes may take together, in MiB.",
		Value:       intValue(func(c *config.Config) int { return c.Lifecycle.Helm.IndexCacheMiB }),
	},
	{
		Name: "SCOUT_HELM_MAX_INDEX_MIB", Group: GroupClusters, Kind: Int,
		Description: "The largest chart repository index the hub reads, in MiB.",
		Value:       intValue(func(c *config.Config) int { return c.Lifecycle.Helm.MaxIndexMiB }),
	},
	{
		Name: "SCOUT_HELM_MAX_CHART_MIB", Group: GroupClusters, Kind: Int,
		Description: "The largest chart archive the hub downloads, in MiB.",
		Value:       intValue(func(c *config.Config) int { return c.Lifecycle.Helm.MaxChartMiB }),
	},
	{
		Name: "SCOUT_HELM_SOURCE_ERROR_TTL", Group: GroupClusters, Kind: Duration,
		Description: "How long the hub remembers that a chart repository or registry did not answer before asking it again.",
		Value:       durationValue(func(c *config.Config) time.Duration { return c.Lifecycle.Helm.SourceErrorTTL }),
	},
	{
		Name: "SCOUT_HELM_SOURCE_CONCURRENCY", Group: GroupClusters, Kind: Int,
		Description: "How many chart lookups one request runs at once.",
		Value:       intValue(func(c *config.Config) int { return c.Lifecycle.Helm.SourceConcurrency }),
	},
	{
		Name: "SCOUT_HELM_MAX_REDIRECTS", Group: GroupClusters, Kind: Int,
		Description: "How many redirects one chart request follows.",
		Value:       intValue(func(c *config.Config) int { return c.Lifecycle.Helm.MaxRedirects }),
	},
	{
		Name: "SCOUT_HELM_CREDENTIALS_TTL", Group: GroupClusters, Kind: Duration,
		Description: "How long the hub keeps a chart source's credentials before reading its Secret again.",
		Value:       durationValue(func(c *config.Config) time.Duration { return c.Lifecycle.Helm.CredentialsTTL }),
	},
	{
		Name: "SCOUT_HELM_ARTIFACT_HUB", Group: GroupClusters, Kind: Bool,
		Description: "Whether \"Install chart\" also searches Artifact Hub and installs the charts it lists, whatever the switch on the Chart sources tab says.",
		Value:       boolValue(func(c *config.Config) bool { return c.Lifecycle.Helm.ArtifactHub }),
	},

	// Sessions, port-forward and files. The extension's sections add rows
	// after the last of this group.
	{
		Name: "SCOUT_UPLOAD_MAX_SESSIONS", Group: GroupSessions, Kind: Int,
		Description: "How many file uploads to pods may run at the same time.",
		Value:       intValue(func(c *config.Config) int { return c.Lifecycle.Upload.MaxConcurrentSessions }),
	},

	// Logs and metrics: the last group, the extension's own groups go before it.
	{
		Name: "SCOUT_LOG_LEVEL", Group: GroupLogs, Kind: Enum,
		Allowed:     []string{"DEBUG", "INFO", "WARN", "ERROR"},
		Description: "How much the hub writes to its log.",
		Value:       func(c *config.Config) string { return c.Logger.Level },
	},
	{
		Name: "SCOUT_LOG_FORMAT", Group: GroupLogs, Kind: Enum,
		Allowed:     []string{"colored", "text", "json"},
		Description: "The format of the hub log. json suits log collectors.",
		Value:       func(c *config.Config) string { return c.Logger.Format },
	},
	{
		Name: "SCOUT_METRICS_ENABLED", Group: GroupLogs, Kind: Bool,
		Description: "Whether the hub collects its internal metrics. The chart key scout.metrics.enabled does not change it: that key turns on the metrics port, SCOUT_METRICS_PORT.",
		Value:       boolValue(func(c *config.Config) bool { return c.Metrics.Enabled }),
	},
	{
		Name: "SCOUT_METRICS_PORT", Group: GroupLogs, Kind: Int,
		Description: "The port that serves the hub's metrics to Prometheus. 0 means no metrics port.",
		Value:       intValue(func(c *config.Config) int { return c.Metrics.Port }),
	},
	{
		Name: "SCOUT_PERF_DETAIL", Group: GroupLogs, Kind: Bool,
		Description: "Adds detailed performance metrics: timings and a breakdown per cluster. They make the metrics larger.",
		Value:       boolValue(func(c *config.Config) bool { return c.Metrics.PerfDetail }),
	},
	{
		Name: "SCOUT_ACCESS_LOG", Group: GroupLogs, Kind: Bool,
		Description: "Writes one line to the hub log for each request: who asked, which call, which cluster, the result and how long it took. Users are named by a keyed hash, not by name.",
		Value:       boolValue(func(c *config.Config) bool { return c.Metrics.AccessLog }),
	},
	{
		Name: "SCOUT_CLUSTER_SIZE_INTERVAL", Group: GroupLogs, Kind: Duration,
		Description: "How often the hub counts the nodes, namespaces and pods of each cluster for its metrics. Each count is a small list request to the cluster.",
		Value:       durationValue(func(c *config.Config) time.Duration { return c.Metrics.ClusterSizeInterval }),
	},
}
