// source.go is the contract between the catalog core and its sources, and the
// per-source Sink the core hands to a source for one epoch.
//
// A source (kubeconfig adapter, registry consumer) owns its transport and
// retries; the core owns merging, naming, collision, noise suppression,
// readiness and fan-out. A source reports state only through its Sink:
//
//   - Replace(entries): the source's COMPLETE current set. Removals are
//     computed as "old minus new", so a member deleted while the source was
//     disconnected yields REMOVED after the next full snapshot. The first
//     Replace marks the source ready (readiness.go).
//   - Upsert(entry, changeType): one member added or changed.
//   - Remove(key): one member gone.
//   - Progress(p): a lossy VALIDATION_PROGRESS for every subscriber that sees
//     all direct members (the pass covers them all).
//
// NOISE SUPPRESSION is a core mechanism switched on per source through
// SourceDescriptor.SuppressUnchangedModified: an Upsert whose canonical record
// is unchanged publishes nothing. The registry source sets it (many CR updates
// have no public difference); the kubeconfig source does not, so ClusterManager
// events pass through as they are — including the repeated MODIFIED of a
// still-UNHEALTHY cluster. Replace is always diff-based for every source.
package catalog

import (
	"context"
	"fmt"
	"time"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
)

// SourceDescriptor is the static identity of a source.
type SourceDescriptor struct {
	// Name labels logs ("kubeconfig", "registry").
	Name string
	// Provider is the only provider the source may report (DIRECT or AGENT).
	// At most one source per provider.
	Provider pbv1.ClusterProvider
	// SuppressUnchangedModified drops an Upsert whose public projection did
	// not change (registry source only).
	SuppressUnchangedModified bool
}

// Source feeds one provider's members into the catalog for one epoch.
type Source interface {
	Descriptor() SourceDescriptor
	// Run reports into sink until ctx is cancelled, then returns. It owns its
	// own reconnects: returning while ctx is still live is a contract
	// violation that ends the catalog epoch (it is logged, never hidden).
	Run(ctx context.Context, sink Sink) error
}

// Sink is the core's write API for one source in one epoch. Calls after the
// epoch ended are ignored. Safe for concurrent use.
type Sink interface {
	// Replace swaps in the source's complete set atomically and marks the
	// source ready. Entries must belong to the source provider, keys unique.
	Replace(entries []Entry) error
	// Upsert adds or changes one member. changeType is the source's own
	// classification for a MODIFIED (kubeconfig passes ClusterManager's);
	// UNSPECIFIED lets the core derive it.
	Upsert(entry Entry, changeType pbv1.ClusterUpdate_ChangeType) error
	// Remove deletes one member; unknown keys are ignored.
	Remove(key string)
	// Progress publishes the latest validation progress (lossy, last wins) to
	// the subscribers that see every direct member.
	Progress(progress *pbv1.ValidationProgress)
}

// ListMetadata is implemented by the source that owns the ListClusters-level
// fields (the kubeconfig source): validation_in_progress, last_validation and
// the current context behind is_active.
type ListMetadata interface {
	ValidationState() (inProgress bool, lastValidation time.Time)
	ActiveKey() string
}

// sourceState is the core-side bookkeeping of one source in one epoch.
// Guarded by Catalog.mu.
type sourceState struct {
	descriptor SourceDescriptor
	ready      chan struct{} // closed on the first Replace
	isReady    bool
}

// sink implements Sink for one source in one epoch.
type sink struct {
	catalog *Catalog
	state   *epochState
	source  *sourceState
}

func (k *sink) accept(entry Entry) error {
	if entry.provider != k.source.descriptor.Provider || entry.key == "" {
		return fmt.Errorf("%w: source %q (%s) reported %s entry %q", ErrInvalidEntry,
			k.source.descriptor.Name, k.source.descriptor.Provider, entry.provider, entry.key)
	}
	return nil
}

func (k *sink) Replace(entries []Entry) error {
	direct := map[string]*pbv1.Cluster{}
	agents := map[string]AgentRecord{}
	for _, entry := range entries {
		if err := k.accept(entry); err != nil {
			return err
		}
		_, dupDirect := direct[entry.key]
		_, dupAgent := agents[entry.key]
		if dupDirect || dupAgent {
			return fmt.Errorf("%w: source %q reported key %q twice in one snapshot",
				ErrInvalidEntry, k.source.descriptor.Name, entry.key)
		}
		if entry.provider == pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT {
			direct[entry.key] = entry.direct
		} else {
			agents[entry.key] = entry.agent
		}
	}

	c := k.catalog
	c.mu.Lock()
	defer c.mu.Unlock()
	if k.state.closed {
		return nil
	}
	if k.source.descriptor.Provider == pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT {
		k.state.direct = direct
	} else {
		k.state.agents = agents
	}
	c.publishLocked(k.state, c.reresolveLocked(k.state))
	if !k.source.isReady {
		k.source.isReady = true
		close(k.source.ready)
	}
	return nil
}

func (k *sink) Upsert(entry Entry, changeType pbv1.ClusterUpdate_ChangeType) error {
	if err := k.accept(entry); err != nil {
		return err
	}
	c := k.catalog
	c.mu.Lock()
	defer c.mu.Unlock()
	if k.state.closed {
		return nil
	}
	var changes []change
	if entry.provider == pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT {
		changes = c.upsertDirectLocked(k.state, entry)
	} else {
		changes = c.upsertAgentLocked(k.state, entry)
	}
	c.publishLocked(k.state, k.applySourceSemantics(changes, entry.key, changeType))
	return nil
}

// applySourceSemantics applies the source's classification to the touched
// key and — for non-suppressing sources — turns an unchanged Upsert into the
// pass-through MODIFIED ClusterManager emitted. A touched key hidden by a key
// collision publishes nothing: the member the viewers see did not change.
func (k *sink) applySourceSemantics(changes []change, key string, changeType pbv1.ClusterUpdate_ChangeType) []change {
	for i := range changes {
		if changes[i].key != key {
			continue
		}
		c := &changes[i]
		if c.old != nil && c.new != nil && c.old.GetProvider() == c.new.GetProvider() &&
			changeType != pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED {
			c.changeType = changeType
		}
		return changes
	}
	if k.source.descriptor.SuppressUnchangedModified {
		return changes
	}
	record := k.state.view[key]
	if record == nil || record.GetProvider() != k.source.descriptor.Provider {
		return changes
	}
	return append(changes, change{key: key, old: record, new: record, changeType: changeType})
}

func (k *sink) Remove(key string) {
	c := k.catalog
	c.mu.Lock()
	defer c.mu.Unlock()
	if k.state.closed {
		return
	}
	if k.source.descriptor.Provider == pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT {
		if _, ok := k.state.direct[key]; !ok {
			return
		}
		delete(k.state.direct, key)
	} else {
		if _, ok := k.state.agents[key]; !ok {
			return
		}
		delete(k.state.agents, key)
	}
	c.publishLocked(k.state, c.reresolveLocked(k.state))
}

func (k *sink) Progress(progress *pbv1.ValidationProgress) {
	if progress == nil {
		return
	}
	c := k.catalog
	c.mu.RLock()
	defer c.mu.RUnlock()
	if k.state.closed {
		return
	}
	for subscription := range k.state.subscriptions {
		if subscription.seesAllDirect {
			subscription.offerProgress(progress)
		}
	}
}
