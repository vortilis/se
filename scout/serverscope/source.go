// Package serverscope is the server half of the access scopes: the RoleBinding
// and ClusterRoleBinding indexes of the hub's clusters, and what they name —
// the namespaces a groups set's scope reviews, a caller's own namespaces and
// cluster-wide grant, and whom a caller's list informers read as. The core's
// access.Registry evaluates (reviews, carry, retry, personal layers) and asks
// this Source, its access.GrantSource, where to.
//
// source.go: the Source — the indexes per cluster, who holds them (attached
// scopes, subscriptions' informer identities) and the changes they report.
// subjects.go: the informer identities.
//
// Lifetime: a cluster's RoleBinding index lives while an attached scope or a
// subject hold uses it; a subject hold (and the ClusterRoleBinding index it
// owns) stays RefreshTTL after its last reference. Forget replaces a held
// cluster's indexes with fresh ones; Stop closes everything.
//
// Lock order: the core's registry never calls the Source under its own lock;
// an index calls the Source (onChange) without its own locks, and the Source
// calls the registry (changed) without s.mu.
package serverscope

import (
	"context"
	"errors"
	"sync"
	"time"

	"vortilis.com/vorpilot/internal/kubernetes/access"
	"vortilis.com/vorpilot/internal/kubernetes/informer"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// callerBackend is what the Source asks the registry's access.ReviewBackend.
type callerBackend interface {
	CallerIdentity(ctx context.Context) (key string, groups []string, user string, ok bool)
	SubjectGroups(groups []string) []string
	IsRemoteCluster(clusterID string) bool
}

// Source is the access.GrantSource of a Server registry.
type Source struct {
	backend  callerBackend
	bindings bindingPool
	ttl      time.Duration
	logger   *logpkg.Logger
	// changed is the registry's GrantsChanged.
	changed func(clusterID string, change access.GrantsChange)
	// debounceAfter, maxDelay: the indexes' debounce (bindingDebounce,
	// bindingMaxDelay; fields so tests can shorten them).
	debounceAfter, maxDelay time.Duration
	// tokenIdentity: every caller reads with every group of the token
	// (SCOUT_INFORMER_IDENTITY=token). Immutable.
	tokenIdentity bool

	mu sync.Mutex
	// indexes: the RoleBinding index of each cluster an attached scope or a
	// subject hold uses.
	indexes map[string]*bindingIndex
	// holds: the clusters whose indexes subscriptions or attached scopes hold
	// for informer identities and personal layers (subjects.go).
	holds     map[string]*subjectHold
	listeners []func(clusterID string, change access.SubjectsChange)
	stopped   bool
}

var _ access.GrantSource = (*Source)(nil)

// NewFactory returns the newSource of access.NewGrantedRegistry: a Source over
// pool's projected RoleBindings and ClusterRoleBindings, read with Scout's own
// credential, told by pool when a cluster's entries are invalidated.
// tokenIdentity is impersonation's SCOUT_INFORMER_IDENTITY=token switch.
func NewFactory(backend access.ReviewBackend, pool *informer.InformerPool, tokenIdentity bool, logger *logpkg.Logger) access.GrantSourceFactory {
	return func(cfg access.Config, changed func(string, access.GrantsChange)) access.GrantSource {
		var bindings bindingPool
		if pool != nil {
			bindings = poolBindings{pool: pool}
		}
		var callers callerBackend
		if backend != nil {
			callers = backend
		}
		source := newSource(callers, bindings, cfg, logger, changed)
		source.tokenIdentity = tokenIdentity
		if pool != nil {
			pool.OnClusterInvalidated(source.invalidated)
		}
		return source
	}
}

// newSource: without bindings (no pool) nothing can be read — only in tests of
// the wiring.
func newSource(backend callerBackend, bindings bindingPool, cfg access.Config, logger *logpkg.Logger,
	changed func(string, access.GrantsChange)) *Source {
	return &Source{
		backend: backend, bindings: bindings, ttl: cfg.RefreshTTL, logger: logger, changed: changed,
		debounceAfter: bindingDebounce, maxDelay: bindingMaxDelay,
		indexes: make(map[string]*bindingIndex), holds: make(map[string]*subjectHold),
	}
}

// Attach implements access.GrantSource: an evaluated scope holds its
// cluster's RoleBinding index and a subject hold — the ClusterRoleBinding
// index its callers' layers read — until it detaches (a scope
// never evaluated never takes them). Both start filling now.
func (s *Source) Attach(clusterID string) func() {
	if s.bindings == nil {
		return func() {}
	}
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return func() {}
	}
	rb := s.roleBindingIndexLocked(clusterID)
	rb.refs++
	hold := s.holdLocked(clusterID)
	crb := hold.crb
	s.mu.Unlock()
	rb.refreshInBackground()
	crb.refreshInBackground()
	var once sync.Once
	return func() { once.Do(func() { s.detach(clusterID, rb, hold) }) }
}

// detach gives back what Attach took — unless Forget replaced it meanwhile.
func (s *Source) detach(clusterID string, rb *bindingIndex, hold *subjectHold) {
	s.mu.Lock()
	var unused *bindingIndex
	if s.indexes[clusterID] == rb {
		if rb.refs--; rb.refs <= 0 {
			delete(s.indexes, clusterID)
			unused = rb
		}
	}
	if s.holds[clusterID] == hold {
		s.releaseHoldLocked(clusterID, hold)
	}
	s.mu.Unlock()
	if unused != nil {
		unused.close()
	}
}

// Candidates implements access.GrantSource: the namespaces where a
// RoleBinding names one of subjects. A refusal of Scout's credential is the
// scope's Problem; the agent's access identity reads them on an agent cluster.
func (s *Source) Candidates(ctx context.Context, clusterID string, subjects []string, limit int) (access.Candidates, error) {
	s.mu.Lock()
	index := s.indexes[clusterID]
	s.mu.Unlock()
	if index == nil {
		return access.Candidates{}, errScopeStopped
	}
	if err := index.ensure(ctx, false); err != nil {
		if errors.Is(err, errBindingsUnreadable) {
			// The only remote clusters are the agent's: their bindings are
			// read by the agent's access identity.
			if s.backend != nil && s.backend.IsRemoteCluster(clusterID) {
				return access.Candidates{Problem: problemAgentBindings}, nil
			}
			return access.Candidates{Problem: problemBindings}, nil
		}
		return access.Candidates{}, err
	}
	names, sharedOnly, truncated := index.candidates(subjects, limit)
	return access.Candidates{Names: names, SharedOnly: sharedOnly, Truncated: truncated}, nil
}

// CallerGrants implements access.GrantSource: user's personal namespaces —
// the RoleBinding index's first list waited for within ctx — and whether a
// ClusterRoleBinding names it, which that index answers only once its first
// list is in.
func (s *Source) CallerGrants(ctx context.Context, clusterID, user string, limit int) (access.CallerGrants, bool) {
	s.mu.Lock()
	index := s.indexes[clusterID]
	var crb *bindingIndex
	if hold := s.holds[clusterID]; hold != nil {
		crb = hold.crb
	}
	s.mu.Unlock()
	if index == nil || index.ensure(ctx, false) != nil {
		return access.CallerGrants{}, false
	}
	grants := access.CallerGrants{Names: index.namespacesOfUser(user)}
	if limit > 0 && len(grants.Names) > limit {
		grants.Names, grants.Truncated = grants.Names[:limit], true
	}
	grants.ClusterWide = crb != nil && crb.namesUser(user)
	return grants, true
}

// Forget implements access.GrantSource: the cluster's RoleBinding index
// goes, and a hold its subscriptions still keep moves to fresh indexes — the
// old ones read with a credential or a cluster entry that is gone. A hold
// nobody references any more goes too.
func (s *Source) Forget(clusterID string) {
	s.mu.Lock()
	index := s.indexes[clusterID]
	delete(s.indexes, clusterID)
	oldCRB, fresh := s.resetHoldLocked(clusterID)
	s.mu.Unlock()
	if index != nil {
		index.close()
	}
	if oldCRB != nil {
		oldCRB.close()
	}
	for _, refill := range fresh {
		refill.refreshInBackground()
	}
}

// Stop implements access.GrantSource: every index closes.
func (s *Source) Stop() {
	s.mu.Lock()
	s.stopped = true
	indexes := s.indexes
	s.indexes = make(map[string]*bindingIndex)
	var crbs []*bindingIndex
	for clusterID, hold := range s.holds {
		if hold.timer != nil {
			hold.timer.Stop()
		}
		delete(s.holds, clusterID)
		crbs = append(crbs, hold.crb)
	}
	s.mu.Unlock()
	for _, index := range indexes {
		index.close()
	}
	for _, crb := range crbs {
		crb.close()
	}
}

// invalidated is the pool listener: the cluster's entries are gone, its
// indexes take new feeds.
func (s *Source) invalidated(clusterID string) {
	s.mu.Lock()
	index := s.indexes[clusterID]
	var crb *bindingIndex
	if hold := s.holds[clusterID]; hold != nil {
		crb = hold.crb
	}
	s.mu.Unlock()
	if index != nil {
		index.invalidated()
	}
	if crb != nil {
		crb.invalidated()
	}
}

// roleBindingIndexLocked returns clusterID's RoleBinding index, creating it.
// Requires s.mu.
func (s *Source) roleBindingIndexLocked(clusterID string) *bindingIndex {
	index := s.indexes[clusterID]
	if index == nil {
		index = newBindingIndex(clusterID, resourceRoleBindings, s.bindings, s.ttl, s.logger, s.roleBindingsChanged)
		index.debounceAfter, index.maxDelay = s.debounceAfter, s.maxDelay
		s.indexes[clusterID] = index
	}
	return index
}

// roleBindingsChanged is the RoleBinding index's debounced report: the
// informer identities' listeners first, then the registry, which
// marks the scopes and layers it touches stale.
func (s *Source) roleBindingsChanged(clusterID string, change bindingChange) {
	s.notifySubjects(clusterID, change, false)
	s.report(clusterID, change, false)
}

// clusterBindingsChanged is the ClusterRoleBinding index's: what the cluster's
// scopes decided about cluster-wide rights, and the layers, may be stale.
func (s *Source) clusterBindingsChanged(clusterID string, change bindingChange) {
	s.notifySubjects(clusterID, change, true)
	s.report(clusterID, change, true)
}

func (s *Source) report(clusterID string, change bindingChange, clusterWide bool) {
	if s.changed == nil {
		return
	}
	s.changed(clusterID, access.GrantsChange{
		ClusterWide: clusterWide, All: change.all, FirstFill: change.firstFill,
		Groups: change.groups, Users: change.users, Namespaces: change.namespaces,
	})
}
