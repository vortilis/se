// dispatch.go holds the two adapters that
// connect the visibility policy Store to the packages that enforce it but must
// not know about it:
//
//   - visibilityAccessGate — the kubernetes.AccessGate of ClusterManager: the
//     identity of the request context decided against the Store's current
//     snapshot. Runs on every per-user rest.Config build and informer acquire,
//     so it only reads an atomic pointer and evaluates a pure function.
//   - visibilityDispatcher — the single consumer of Store change signals on a
//     pod. Every snapshot change is applied in one fixed order: first whom an
//     administrator keeps out (accessEnforcer, access.go),
//     then Catalog.SetPolicy(S) → StreamGate.CancelWhere(hidden by S) → close
//     exec sessions → close remote port-forwards (all with the same S).
//
// Why that order: a discovery watch is admitted against
// the catalog's snapshot, the other streams against the Store's. Installing S
// in the catalog before the stream closure means a stream admitted after the
// closure saw S; one admitted before it is scoped and caught by it. A newer
// snapshot published meanwhile raises another signal, and the next round
// applies it in the same order — the dispatcher never mixes two snapshots in
// one round.
//
// The closure predicate never closes for "policy not loaded" (that is a
// transient state, the request paths answer Unavailable), never for an admin
// or an identity-less (system) scope, and takes the key from the same
// classifier CheckAccess uses, kubernetes.(*ClusterManager).AccessKey through
// clusterKeys (an existing kubeconfig context is direct, a direct rc-* wins,
// otherwise a key the agent provider owns is agent, otherwise the ID is not a
// member and nothing is closed) — one
// rule, so the gate and the closure cannot disagree on a key. A stream's admin
// decision is the StreamGate's, made when it was scoped; a session's is made
// here from its owner's groups (the core records the user and groups only) by
// the same admin groups (oidcconfig.Config.IsAdminGroups), which are fixed at
// start-up, so both agree with the decision at creation.
package hub

import (
	"context"

	"vortilis.com/vorpilot/internal/clusteraccess"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
	"vortilis.com/vorpilot/internal/kubernetes"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// policySource is the read side of *visibility.Store the dispatcher and the
// gate use: the current snapshot (never nil) and latest-wins change signals.
type policySource interface {
	Snapshot() *visibility.Snapshot
	Subscribe() (<-chan struct{}, func())
}

// policyInstaller is the slice of *catalog.Catalog that receives the policy.
type policyInstaller interface {
	SetPolicy(snapshot *visibility.Snapshot)
}

// scopedStreamCloser is the slice of *oidc.StreamGate the dispatcher closes
// streams through.
type scopedStreamCloser interface {
	CancelWhere(match func(oidc.StreamScope) bool) int
}

// scopedSessionCloser is what the dispatcher, and the closer of the sessions
// of users who lost a group (sessiongroups.go), close exec sessions and remote
// port-forwards through (sessionClosers). Neither waits for the sessions to
// stop (bounded detached tails); a port-forward's helper is told why with a
// bounded wait each, so both callers run them on their own goroutine.
type scopedSessionCloser interface {
	CloseExecSessionsWhere(match func(session.SessionScope) bool) int
	CloseRemotePortForwardsWhere(match func(session.SessionScope) bool) int
}

// sessionClosers is the scopedSessionCloser of a pod: exec sessions are the
// session manager's, remote port-forwards their own manager's (nil
// where hub port-forward does not run). Both closers are nil-safe.
type sessionClosers struct {
	execs        *session.SessionManager
	portForwards *remotepf.Manager
}

func (c sessionClosers) CloseExecSessionsWhere(match func(session.SessionScope) bool) int {
	return c.execs.CloseExecSessionsWhere(match)
}

func (c sessionClosers) CloseRemotePortForwardsWhere(match func(session.SessionScope) bool) int {
	return c.portForwards.CloseRemotePortForwardsWhere(match)
}

// clusterKeyClassifier classifies a cluster ID into a visibility key
// (member=false: not a cluster this pod could serve). The pod's is clusterKeys,
// over the same method that backs CheckAccess.
type clusterKeyClassifier interface {
	AccessKey(clusterID string) (visibility.Key, bool)
}

// clusterKeys is the ClusterManager's neutral access key seen as the policy's
// key (policyKey): the classifier CheckAccess uses, so the gate, the closure
// and kubectl access cannot disagree on a key. A nil manager classifies
// nothing (AccessKey is nil-receiver safe).
type clusterKeys struct {
	clusters *kubernetes.ClusterManager
}

// AccessKey returns the policy key of clusterID, or the zero key and false for
// an ID that is not a member.
func (k clusterKeys) AccessKey(clusterID string) (visibility.Key, bool) {
	key, member := k.clusters.AccessKey(clusterID)
	if !member {
		return visibility.Key{}, false
	}
	return policyKey(key), true
}

// policyKey is the policy's key for the core's: the agent shape is the
// syntactic one (agentconfig.IsAgentClusterKey) that the catalog, the admin
// service and kubectl access use too, whether or not agents are enabled — so
// a policy entry reads the same in the list and at the gate.
func policyKey(key clusteraccess.Key) visibility.Key {
	return visibility.KeyOf(key, agentconfig.IsAgentClusterKey(key.ID))
}

var (
	_ policySource          = (*visibility.Store)(nil)
	_ policyInstaller       = (*catalog.Catalog)(nil)
	_ scopedStreamCloser    = (*oidc.StreamGate)(nil)
	_ scopedSessionCloser   = sessionClosers{}
	_ clusterKeyClassifier  = clusterKeys{}
	_ kubernetes.AccessGate = visibilityAccessGate{}
)

// visibilityAccessGate implements kubernetes.AccessGate over the pod's policy
// Store (contract on kubernetes.AccessGate).
type visibilityAccessGate struct {
	policy   func() *visibility.Snapshot
	identity func(ctx context.Context) visibility.Identity
}

// newVisibilityAccessGate decides by the verified OIDC identity of the
// request (admin per oidcCfg, groups of the ID token) against source.
func newVisibilityAccessGate(source policySource, identity func(ctx context.Context) visibility.Identity) visibilityAccessGate {
	return visibilityAccessGate{policy: source.Snapshot, identity: identity}
}

// Check: no OIDC user → visible (system paths, PF-token attach); otherwise
// visibility.Decide, which lets an admin through even before the policy loads
// and refuses a non-admin with OutcomeNotLoaded until it does. The core's
// neutral key becomes the policy's through policyKey.
func (g visibilityAccessGate) Check(ctx context.Context, key clusteraccess.Key) visibility.Outcome {
	if identity.UserFromContext(ctx) == "" {
		return visibility.OutcomeVisible
	}
	return visibility.Decide(g.identity(ctx), g.policy(), policyKey(key))
}

// visibilityDispatcher applies every policy change of a pod. Only its run
// goroutine touches last; dispatch is not safe for concurrent use. Build it
// with newVisibilityDispatcher.
type visibilityDispatcher struct {
	source   policySource
	access   *accessEnforcer // nil-safe
	catalog  policyInstaller // nil on scout-pf (no catalog there)
	streams  scopedStreamCloser
	sessions scopedSessionCloser
	keys     clusterKeyClassifier // the pod's ClusterManager
	// isAdmin decides admin from the unmapped groups a session's owner was
	// created with (the core records no admin decision); nil — nobody is admin,
	// the fail-closed direction.
	isAdmin func(groups []string) bool
	log     *logpkg.Logger

	// last is the snapshot of the previous round: the Store publishes a new
	// pointer for every change, so an equal pointer means nothing to apply.
	last *visibility.Snapshot
}

// dispatcherParts are the closers and sources a dispatcher applies a policy
// through; access, catalog, streams and sessions may be nil where a pod has
// none.
type dispatcherParts struct {
	source   policySource
	access   *accessEnforcer
	catalog  policyInstaller
	streams  scopedStreamCloser
	sessions scopedSessionCloser
	keys     clusterKeyClassifier
	log      *logpkg.Logger
}

// newVisibilityDispatcher builds a pod's dispatcher. isAdmin is required by
// signature: the sessions' admin decision is made here, from their owners'
// groups, so a wiring that forgot it would close every admin's exec session
// and remote port-forward on the first policy change. nil still means nobody
// is admin (fail-closed), never everybody.
func newVisibilityDispatcher(parts dispatcherParts, isAdmin func(groups []string) bool) *visibilityDispatcher {
	return &visibilityDispatcher{
		source: parts.source, access: parts.access, catalog: parts.catalog, streams: parts.streams, sessions: parts.sessions,
		keys: parts.keys, isAdmin: isAdmin, log: parts.log,
	}
}

// ownerAdmin is the admin decision for a session owner's groups.
func (d *visibilityDispatcher) ownerAdmin(groups []string) bool {
	return d.isAdmin != nil && d.isAdmin(groups)
}

// run applies the current snapshot once, then every signaled change until
// ctx ends. signal must come from source.Subscribe() taken BEFORE this first
// read, so no publication can fall between the read and the subscription.
func (d *visibilityDispatcher) run(ctx context.Context, signal <-chan struct{}) {
	d.dispatch(d.source.Snapshot())
	for {
		select {
		case <-ctx.Done():
			return
		case <-signal:
			d.dispatch(d.source.Snapshot())
		}
	}
}

// dispatch applies one snapshot in the fixed order of the file comment.
// Every step returns without waiting for what it closes.
func (d *visibilityDispatcher) dispatch(snapshot *visibility.Snapshot) {
	if snapshot == d.last {
		return
	}
	d.last = snapshot
	d.access.apply("")
	if d.catalog != nil {
		d.catalog.SetPolicy(snapshot)
	}
	hidden := hiddenUnder(snapshot, d.keys)
	var streams int
	if d.streams != nil {
		streams = d.streams.CancelWhere(func(scope oidc.StreamScope) bool {
			return hidden(scope.ClusterID, scope.User, scope.Groups, scope.Admin)
		})
	}
	var execs, portForwards int
	if d.sessions != nil {
		closes := func(scope session.SessionScope) bool {
			return hidden(scope.ClusterID, scope.Owner.User, scope.Owner.Groups, d.ownerAdmin(scope.Owner.Groups))
		}
		execs = d.sessions.CloseExecSessionsWhere(closes)
		portForwards = d.sessions.CloseRemotePortForwardsWhere(closes)
	}
	if d.log != nil && streams+execs+portForwards > 0 {
		d.log.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
			"revision":      snapshot.Revision(),
			"streams":       streams,
			"exec_sessions": execs,
			"port_forwards": portForwards,
		}).Info("Cluster visibility changed: closed what the new policy hides")
	}
}

// hiddenUnder is the closure predicate for one snapshot: true only when the
// policy loaded and hides the cluster from a non-admin OIDC identity. Key
// classifications are memoized for the round, so one cluster keeps one
// provider across the stream, exec and port-forward steps; the memo is used
// by the dispatching goroutine only (every closer calls match synchronously).
func hiddenUnder(snapshot *visibility.Snapshot, classifier clusterKeyClassifier) func(clusterID, user string, groups []string, admin bool) bool {
	type classified struct {
		key    visibility.Key
		member bool
	}
	keys := make(map[string]classified)
	return func(clusterID, user string, groups []string, admin bool) bool {
		if user == "" || admin || !snapshot.Loaded() {
			return false
		}
		entry, ok := keys[clusterID]
		if !ok {
			entry.key, entry.member = classifier.AccessKey(clusterID)
			keys[clusterID] = entry
		}
		if !entry.member {
			return false
		}
		return visibility.Decide(visibility.Identity{Groups: groups}, snapshot, entry.key) == visibility.OutcomeInvisible
	}
}
