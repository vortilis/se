// subjects.go — the identity a Server caller's list informer reads as:
// the caller's groups that the cluster's bindings name, and the
// caller's own name only when a binding names it.
//
// Two indexes per cluster feed it: the RoleBinding index the scopes already
// use (binding_index.go) and one of ClusterRoleBindings, read the same way.
// Their readability is separate: an agent installed by an older chart reads
// RoleBindings but not ClusterRoleBindings, and the scopes need only the
// former. Subscriptions hold both while they are open (HoldSubjects) and for
// RefreshTTL after the last one closes, so a cluster nobody views keeps no
// watch on its bindings; an attached scope holds them too.
//
// Relevance follows the scope of the request: an informer of
// namespace X — ClusterRoleBindings and the RoleBindings of X; a cluster-wide
// one — ClusterRoleBindings only, the only bindings that grant listing across
// the cluster. Only who is named counts, not which role: a role or rule change
// of a named subject leaves keys alone, and the API server applies the new
// rights to the informer that reads with them.
package serverscope

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/syntheticusers"
	"vortilis.com/vorpilot/internal/identity"
	"vortilis.com/vorpilot/internal/kubernetes/access"
	"vortilis.com/vorpilot/internal/kubernetes/informer"
)

// Fallback reasons: why a caller reads with every group of the token.
const (
	FallbackDisabled      = "disabled"       // SCOUT_INFORMER_IDENTITY=token
	FallbackRBUnreadable  = "rb_unreadable"  // Scout may not list RoleBindings
	FallbackCRBUnreadable = "crb_unreadable" // nor ClusterRoleBindings (an older agent)
)

// subjectHold counts what holds a cluster's binding indexes — subscriptions
// and attached scopes.
type subjectHold struct {
	refs  int
	timer *time.Timer
	crb   *bindingIndex
}

// HoldSubjects implements access.GrantSource: keeps clusterID's binding
// indexes while the caller holds them (a Server subscription), and starts
// filling them. The release is idempotent; after the last one the indexes
// stay RefreshTTL. A no-op without bindings and after Stop.
func (s *Source) HoldSubjects(clusterID string) func() {
	if s.bindings == nil {
		return func() {}
	}
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return func() {}
	}
	hold := s.holdLocked(clusterID)
	rb, crb := s.indexes[clusterID], hold.crb
	s.mu.Unlock()
	rb.refreshInBackground()
	crb.refreshInBackground()
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.holds[clusterID] == hold {
				s.releaseHoldLocked(clusterID, hold)
			}
		})
	}
}

// holdLocked takes one reference on clusterID's hold, creating it — with its
// ClusterRoleBinding index and a reference on the RoleBinding index. The
// caller starts filling both outside s.mu. Requires s.mu.
func (s *Source) holdLocked(clusterID string) *subjectHold {
	hold := s.holds[clusterID]
	if hold == nil {
		hold = &subjectHold{crb: s.clusterRoleBindingIndex(clusterID)}
		s.holds[clusterID] = hold
		s.roleBindingIndexLocked(clusterID).refs++
	}
	hold.refs++
	if hold.timer != nil {
		hold.timer.Stop()
		hold.timer = nil
	}
	return hold
}

// clusterRoleBindingIndex creates a ClusterRoleBinding index for clusterID.
func (s *Source) clusterRoleBindingIndex(clusterID string) *bindingIndex {
	index := newBindingIndex(clusterID, resourceClusterRoleBindings, s.bindings, s.ttl, s.logger, s.clusterBindingsChanged)
	index.debounceAfter, index.maxDelay = s.debounceAfter, s.maxDelay
	return index
}

// releaseHoldLocked gives one reference back; after the last one the indexes
// stay RefreshTTL. Requires s.mu.
func (s *Source) releaseHoldLocked(clusterID string, hold *subjectHold) {
	if hold.refs--; hold.refs > 0 || s.stopped {
		return
	}
	hold.timer = time.AfterFunc(s.ttl, func() { s.dropHold(clusterID, hold) })
}

// dropHold closes a hold still without references, and the RoleBinding index
// when nothing else uses it.
func (s *Source) dropHold(clusterID string, hold *subjectHold) {
	s.mu.Lock()
	if s.holds[clusterID] != hold || hold.refs > 0 {
		s.mu.Unlock()
		return
	}
	delete(s.holds, clusterID)
	var unusedRB *bindingIndex
	if rb := s.indexes[clusterID]; rb != nil {
		if rb.refs--; rb.refs <= 0 {
			delete(s.indexes, clusterID)
			unusedRB = rb
		}
	}
	s.mu.Unlock()
	hold.crb.close()
	if unusedRB != nil {
		unusedRB.close()
	}
}

// resetHoldLocked (Forget) keeps clusterID's hold — its subscriptions are
// still open — on fresh indexes: Forget dropped the RoleBinding index, and
// the old ones read with a credential or a cluster entry that is gone.
// Returns the old ClusterRoleBinding index to close and the new indexes to
// fill, nil when nothing holds the cluster. A hold nobody references any more
// (the forgotten scopes detached first) goes instead, with no fresh indexes
// for a cluster that is gone. Requires s.mu.
func (s *Source) resetHoldLocked(clusterID string) (old *bindingIndex, fresh []*bindingIndex) {
	hold := s.holds[clusterID]
	if hold == nil {
		return nil, nil
	}
	if hold.refs <= 0 {
		if hold.timer != nil {
			hold.timer.Stop()
		}
		delete(s.holds, clusterID)
		return hold.crb, nil
	}
	old = hold.crb
	hold.crb = s.clusterRoleBindingIndex(clusterID)
	rb := s.roleBindingIndexLocked(clusterID)
	rb.refs++
	return old, []*bindingIndex{rb, hold.crb}
}

// heldIndexes returns clusterID's held indexes; nil when not held.
func (s *Source) heldIndexes(clusterID string) (rb, crb *bindingIndex) {
	s.mu.Lock()
	defer s.mu.Unlock()
	hold := s.holds[clusterID]
	if hold == nil {
		return nil, nil
	}
	return s.indexes[clusterID], hold.crb
}

// SubjectsGenerationOf implements access.GrantSource: clusterID's current
// generation (zero when its indexes are not held).
func (s *Source) SubjectsGenerationOf(clusterID string) access.SubjectsGeneration {
	rb, crb := s.heldIndexes(clusterID)
	if rb == nil || crb == nil {
		return access.SubjectsGeneration{}
	}
	return access.SubjectsGeneration{Namespaced: rb.generation(), ClusterWide: crb.generation()}
}

// InformerIdentity implements access.GrantSource: the identity the caller in
// ctx reads a list of clusterID as — of namespace, or across the cluster when
// namespace is "". The zero Identity (Scout's own credential) when Scout does
// not impersonate the caller. The caller holds the cluster's subjects
// (HoldSubjects); ctx bounds the wait for their first list.
func (s *Source) InformerIdentity(ctx context.Context, clusterID, namespace string) (informer.Identity, access.IdentityDecision, error) {
	if s.backend == nil {
		return informer.Identity{}, access.IdentityDecision{}, nil
	}
	_, groups, user, ok := s.backend.CallerIdentity(ctx)
	if !ok {
		return informer.Identity{}, access.IdentityDecision{}, nil
	}
	token := informer.Identity{Kind: informer.IdentityFull, User: user, Groups: append([]string(nil), groups...)}
	if s.tokenIdentity {
		return token, access.IdentityDecision{Fallback: FallbackDisabled}, nil
	}
	rb, crb := s.heldIndexes(clusterID)
	if rb == nil || crb == nil {
		return informer.Identity{}, access.IdentityDecision{}, access.ErrSubjectsUnavailable
	}
	if fallback, err := readable(ctx, rb, crb); err != nil || fallback != "" {
		return token, access.IdentityDecision{Fallback: fallback}, err
	}
	named, users, generation := namedSubjects(rb, crb, namespace)
	relevant := make([]string, 0, len(groups))
	for _, group := range groups {
		for _, name := range s.backend.SubjectGroups([]string{group}) {
			if _, ok := named[name]; ok {
				relevant = append(relevant, group)
			}
		}
	}
	sort.Strings(relevant)
	decision := access.IdentityDecision{Generation: generation}
	if _, personal := users[user]; personal {
		return informer.Identity{Kind: informer.IdentityPersonal, User: user, Groups: relevant}, decision, nil
	}
	return informer.Identity{Kind: informer.IdentityShared, User: syntheticusers.InformerGroupsetUser, Groups: relevant}, decision, nil
}

// CallerFacingMessage implements access.GrantSource: an API server message
// about the groups-set user, which the caller never heard of, is about the
// caller's groups — a shared informer reads with the groups bindings name.
func (s *Source) CallerFacingMessage(message string) string {
	return strings.ReplaceAll(message, `User "`+syntheticusers.InformerGroupsetUser+`"`, "Your groups")
}

// OnSubjectsChanged implements access.GrantSource. Listeners are called on an
// index's debounce goroutine, without the source's lock.
func (s *Source) OnSubjectsChanged(listener func(clusterID string, change access.SubjectsChange)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listeners = append(s.listeners, listener)
}

// readable waits (within ctx) for both indexes' first list: a fallback when
// RBAC refuses Scout one of them, access.ErrSubjectsUnavailable when either
// cannot be read now.
func readable(ctx context.Context, rb, crb *bindingIndex) (string, error) {
	for _, index := range []struct {
		index    *bindingIndex
		fallback string
	}{{rb, FallbackRBUnreadable}, {crb, FallbackCRBUnreadable}} {
		err := index.index.awaitFilled(ctx)
		if err == nil {
			// Filled: answers at once, from the maps or the refusal, and
			// leaves whatever the feed needs to the background.
			err = index.index.ensure(ctx, false)
		}
		switch {
		case err == nil:
		case errors.Is(err, errBindingsUnreadable):
			return index.fallback, nil
		default:
			return "", access.ErrSubjectsUnavailable
		}
	}
	return "", nil
}

// subjectsPoll is how often awaitFilled looks at an index being filled.
const subjectsPoll = 20 * time.Millisecond

// awaitFilled waits within ctx for the index's first fill, which the
// background runs (HoldSubjects started it), without taking acquireMu: that
// work may hold it for a long first list, and a subscription must not wait
// past its own deadline. errBindingsUnreadable as soon as RBAC refuses the
// feed.
func (b *bindingIndex) awaitFilled(ctx context.Context) error {
	for {
		b.mu.Lock()
		filled, closed := b.filled, b.closed
		b.mu.Unlock()
		switch {
		case closed:
			return errScopeStopped
		case filled:
			return nil
		case b.unreadable():
			return errBindingsUnreadable
		}
		b.refreshInBackground()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(subjectsPoll):
		}
	}
}

// namedSubjects is who the bindings of namespace's scope name: the
// ClusterRoleBindings', plus namespace's RoleBindings' unless namespace is ""
// (a cluster-wide informer). Kubernetes-reserved names are left out: the API
// server adds system:authenticated itself, and Scout never impersonates one.
func namedSubjects(rb, crb *bindingIndex, namespace string) (groups, users map[string]struct{}, gen access.SubjectsGeneration) {
	groups, users, gen.ClusterWide = crb.subjects("")
	if namespace != "" {
		var rbGroups, rbUsers map[string]struct{}
		rbGroups, rbUsers, gen.Namespaced = rb.subjects(namespace)
		merge(groups, rbGroups)
		merge(users, rbUsers)
	} else {
		gen.Namespaced = rb.generation()
	}
	for name := range groups {
		if isReserved(name) {
			delete(groups, name)
		}
	}
	return groups, users, gen
}

func merge(into, from map[string]struct{}) {
	for name := range from {
		into[name] = struct{}{}
	}
}

func isReserved(name string) bool {
	return strings.HasPrefix(name, identity.KubernetesReservedPrefix)
}

// notifySubjects tells the listeners about change. A first fill alone names
// nobody: informer identities wait for it anyway.
func (s *Source) notifySubjects(clusterID string, change bindingChange, clusterWide bool) {
	if change.firstFill && !change.all {
		return
	}
	s.mu.Lock()
	listeners := make([]func(string, access.SubjectsChange), len(s.listeners))
	copy(listeners, s.listeners)
	s.mu.Unlock()
	if len(listeners) == 0 {
		return
	}
	out := access.SubjectsChange{ClusterWide: clusterWide, All: change.all,
		Namespaces: sortedNames(change.namespaces), Groups: sortedNames(change.groups), Users: sortedNames(change.users)}
	for _, listener := range listeners {
		listener(clusterID, out)
	}
}

func sortedNames(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for name := range set {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
