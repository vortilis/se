// store_write.go is the Store's write path: the admin API's Set and SetMany
// (many clusters in one write), the kubectl section's SetKubectl and the
// RemoveAgentRegistration hook's DeleteIf. SetSignIn (sign_in.go),
// SetDefault (default.go) and the writes of the access section (access.go)
// follow the same steps; the last have no expected revision and retry every lost race.
//
//  1. The document is built from a FRESH API Get, never from the local
//     snapshot, so a lagging watch cannot make a write drop someone else's
//     entry.
//  2. Right after that Get, a document that does not parse or has an unknown
//     schemaVersion is left alone: ErrDocumentUnreadable, nothing written.
//     This check precedes the revision comparison.
//  3. Set compares expectedRevision with the fetched object's
//     resourceVersion ("" when the Secret does not exist).
//  4. Update carries that resourceVersion (optimistic concurrency); a missing
//     Secret is Created. A lost race — Update Conflict, Update NotFound (the
//     Secret was deleted between Get and Update), Create AlreadyExists — is
//     ErrRevisionMismatch for Set, without retry.
//  5. The written object goes through the same publish → signal path as a
//     watch event (Store.applyWritten).
//  6. DeleteIf retries Get + Update on Conflict until WriteTimeout.
package visibility

import (
	"context"
	"encoding/json"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"vortilis.com/vorpilot/internal/enterprise/labels"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// Change is what Set does to one cluster's entry: Assign or Reset.
type Change struct {
	reset       bool
	dropKubectl bool
	entry       Entry
	agentShaped bool
}

// Assign writes entry for the cluster. agentShaped is the caller's rc-* check
// of the cluster id: an agent entry on an id without that shape is refused,
// because a read would treat it as invalid.
func Assign(entry Entry, agentShaped bool) Change {
	return Change{entry: entry, agentShaped: agentShaped}
}

// Reset removes the cluster's raw entry whatever its content or provider
// (orphan, invalid, other provider), returning it to the default.
func Reset() Change { return Change{reset: true} }

// Forget is Reset plus the cluster's own kubectl rule, for an id that is not
// in the catalog: nothing else shows or removes that rule, and it would apply
// to another cluster that takes the name.
func Forget() Change { return Change{reset: true, dropKubectl: true} }

// ClusterChange is one cluster's part of a SetMany.
type ClusterChange struct {
	ClusterID string
	Change    Change
}

// Set applies change to clusterID if the stored revision equals
// expectedRevision ("" = the Secret does not exist) and returns the new
// revision: SetMany of one change.
func (s *Store) Set(ctx context.Context, clusterID string, change Change, expectedRevision string) (string, error) {
	return s.SetMany(ctx, []ClusterChange{{ClusterID: clusterID, Change: change}}, expectedRevision)
}

// SetMany applies every change in one write of the document if the stored
// revision equals expectedRevision ("" = the Secret does not exist) and
// returns the new revision: one compare-and-swap, all or nothing. Every
// change is validated before the read, so an invalid one writes nothing.
// Other entries and unknown fields are preserved byte for byte. Errors:
// ErrInvalidPolicy (also no changes, an empty or repeated cluster id),
// ErrDocumentUnreadable, ErrRevisionMismatch, ErrDocumentTooLarge, or a
// wrapped API error. Changes that alter nothing (reset of an absent entry,
// assign of identical bytes) write nothing and return the current revision.
func (s *Store) SetMany(ctx context.Context, changes []ClusterChange, expectedRevision string) (string, error) {
	if len(changes) == 0 {
		return "", fmt.Errorf("%w: no cluster to change", ErrInvalidPolicy)
	}
	raws := make([]json.RawMessage, len(changes))
	seen := make(map[string]bool, len(changes))
	for i, item := range changes {
		if item.ClusterID == "" {
			return "", fmt.Errorf("%w: empty cluster id", ErrInvalidPolicy)
		}
		if seen[item.ClusterID] {
			return "", fmt.Errorf("%w: cluster %q given twice", ErrInvalidPolicy, item.ClusterID)
		}
		seen[item.ClusterID] = true
		if item.Change.reset {
			continue
		}
		if err := item.Change.entry.Validate(item.Change.agentShaped); err != nil {
			return "", fmt.Errorf("cluster %q: %w", item.ClusterID, err)
		}
		encoded, err := encodeEntry(item.Change.entry)
		if err != nil {
			return "", err
		}
		raws[i] = encoded
	}

	ctx, cancel := context.WithTimeout(ctx, s.opts.WriteTimeout)
	defer cancel()

	base, doc, err := s.readFresh(ctx)
	if err != nil {
		return "", err
	}
	revision := revisionOf(base)
	if revision != expectedRevision {
		return "", fmt.Errorf("%w: expected %q, stored %q", ErrRevisionMismatch, expectedRevision, revision)
	}
	changed := false
	var forgotten []string
	for i, item := range changes {
		if applyChange(doc, item.ClusterID, item.Change.reset, raws[i]) {
			changed = true
		}
		if item.Change.dropKubectl {
			forgotten = append(forgotten, item.ClusterID)
		}
	}
	if section, removed := removeKubectlClusters(doc.extra[fieldKubectl], forgotten, ""); removed {
		doc.extra[fieldKubectl] = section
		changed = true
	}
	if !changed {
		return revision, nil
	}

	written, err := s.write(ctx, base, doc)
	if err != nil {
		if lostRace(err, base != nil) {
			return "", fmt.Errorf("%w: %v", ErrRevisionMismatch, err)
		}
		return "", err
	}
	s.applyWritten(written)
	return written.ResourceVersion, nil
}

// SetKubectl replaces the kubectl section if the stored revision
// equals expectedRevision ("" = the Secret does not exist) and returns the new
// revision. The visibility entries and every other field are preserved byte
// for byte; an unreadable kubectl section is replaced (that is how an admin
// repairs it), an unreadable document is not touched. Errors:
// ErrInvalidKubectlPolicy, ErrDocumentUnreadable, ErrRevisionMismatch,
// ErrDocumentTooLarge, or a wrapped API error. Settings identical to the
// stored section write nothing and return the current revision.
func (s *Store) SetKubectl(ctx context.Context, settings KubectlSettings, expectedRevision string) (string, error) {
	raw, err := encodeKubectl(settings)
	if err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(ctx, s.opts.WriteTimeout)
	defer cancel()

	base, doc, err := s.readFresh(ctx)
	if err != nil {
		return "", err
	}
	revision := revisionOf(base)
	if revision != expectedRevision {
		return "", fmt.Errorf("%w: expected %q, stored %q", ErrRevisionMismatch, expectedRevision, revision)
	}
	if existing, ok := doc.extra[fieldKubectl]; ok && string(existing) == string(raw) {
		return revision, nil
	}
	doc.extra[fieldKubectl] = raw

	written, err := s.write(ctx, base, doc)
	if err != nil {
		if lostRace(err, base != nil) {
			return "", fmt.Errorf("%w: %v", ErrRevisionMismatch, err)
		}
		return "", err
	}
	s.applyWritten(written)
	return written.ResourceVersion, nil
}

// applyChange mutates doc and reports whether it changed.
func applyChange(doc *document, clusterID string, reset bool, raw json.RawMessage) bool {
	if reset {
		return doc.remove(clusterID)
	}
	if existing, ok := doc.clusters[clusterID]; ok && string(existing) == string(raw) {
		return false
	}
	doc.put(clusterID, raw)
	return true
}

// DeleteIf removes clusterID's visibility entry and its kubectl override,
// each only if recorded for provider (a direct context sharing an
// rc-* id keeps its own), each independently of the other. It reports whether
// anything was removed. Conflicts are retried with a fresh Get until
// WriteTimeout; nothing to remove, or a Secret that is gone, is not an error.
func (s *Store) DeleteIf(ctx context.Context, clusterID string, provider Provider) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, s.opts.WriteTimeout)
	defer cancel()

	for attempt := 1; ; attempt++ {
		base, doc, err := s.readFresh(ctx)
		if err != nil {
			return false, err
		}
		if base == nil || !removeClusterRecords(doc, clusterID, provider) {
			return false, nil
		}

		written, err := s.write(ctx, base, doc)
		switch {
		case err == nil:
			s.applyWritten(written)
			return true, nil
		case apierrors.IsNotFound(err):
			return false, nil
		case !apierrors.IsConflict(err):
			return false, err
		}
		if ctx.Err() != nil {
			return false, fmt.Errorf("delete visibility entry %q: conflict retries exhausted after %d attempts: %w", clusterID, attempt, ctx.Err())
		}
		s.logDebug("cluster visibility: delete of %q conflicted (attempt %d), retrying", clusterID, attempt)
	}
}

// removeClusterRecords drops clusterID's visibility entry and kubectl
// override from doc where each was recorded for provider, and reports whether
// doc changed.
func removeClusterRecords(doc *document, clusterID string, provider Provider) bool {
	changed := false
	if raw, ok := doc.clusters[clusterID]; ok {
		if entry, _ := parseEntry(raw); entry.Provider == provider {
			doc.remove(clusterID)
			changed = true
		}
	}
	if section, removed := removeKubectlClusters(doc.extra[fieldKubectl], []string{clusterID}, provider); removed {
		doc.extra[fieldKubectl] = section
		changed = true
	}
	return changed
}

// readFresh is the Get every write starts from. A missing Secret is (nil,
// empty document); an unreadable one is ErrDocumentUnreadable.
func (s *Store) readFresh(ctx context.Context) (*corev1.Secret, *document, error) {
	secret, err := s.secrets.Get(ctx, SecretName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, newDocument(), nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("get Secret %s/%s: %w", s.namespace, SecretName, err)
	}
	doc, err := decodeDocument(secret.Data[DataKey])
	if err != nil {
		return secret, nil, err
	}
	return secret, doc, nil
}

// write Creates the Secret when base is nil, otherwise Updates a copy of base
// (same resourceVersion, other data keys and labels kept).
func (s *Store) write(ctx context.Context, base *corev1.Secret, doc *document) (*corev1.Secret, error) {
	data, err := doc.encode()
	if err != nil {
		return nil, err
	}
	if base == nil {
		created, err := s.secrets.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      SecretName,
				Namespace: s.namespace,
				Labels:    map[string]string{labels.ManagedByKey: labels.ManagedByValue},
			},
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{DataKey: data},
		}, metav1.CreateOptions{})
		if err != nil {
			return nil, fmt.Errorf("create Secret %s/%s: %w", s.namespace, SecretName, err)
		}
		return created, nil
	}
	next := base.DeepCopy()
	if next.Data == nil {
		next.Data = map[string][]byte{}
	}
	next.Data[DataKey] = data
	if next.Labels == nil {
		next.Labels = map[string]string{}
	}
	next.Labels[labels.ManagedByKey] = labels.ManagedByValue
	updated, err := s.secrets.Update(ctx, next, metav1.UpdateOptions{})
	if err != nil {
		return nil, fmt.Errorf("update Secret %s/%s: %w", s.namespace, SecretName, err)
	}
	return updated, nil
}

// lostRace is a write that lost to a concurrent writer. NotFound counts only
// for an Update (the Secret was deleted after the Get); on a Create it means
// the namespace is missing, which is not a race.
func lostRace(err error, updating bool) bool {
	return apierrors.IsConflict(err) || apierrors.IsAlreadyExists(err) || (updating && apierrors.IsNotFound(err))
}

// revisionOf is the CAS revision of a fetched Secret ("" when absent).
func revisionOf(secret *corev1.Secret) string {
	if secret == nil {
		return ""
	}
	return secret.ResourceVersion
}

func (s *Store) logDebug(format string, args ...any) {
	if s.opts.Logger != nil {
		s.opts.Logger.TypedDebugf(logpkg.LogTypeKubernetes, format, args...)
	}
}
