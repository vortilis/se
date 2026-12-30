// snapshot.go is the immutable, parsed view of the policy Secret that every
// reader (decision, catalog projection, admin listing) works from.
//
// A Snapshot is built once per published state and never mutated, so it is
// shared across goroutines without locks. States:
//   - not loaded: the Secret was never read (start-up, Forbidden) — Decide
//     returns OutcomeNotLoaded for non-admins;
//   - loaded, unreadable: the document does not parse or has an unknown
//     schemaVersion — every cluster is admin-only;
//   - loaded: per-entry decisions, a missing Secret being an empty document.
package visibility

import (
	"fmt"
	"sort"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// RecordedEntry is one entry of the document as this build reads it. Err is
// non-nil (wrapping ErrInvalidPolicy) when the entry does not decode or fails
// the key-independent validation; Entry then holds whatever did decode
// (notably Provider), for listings and for DeleteIf. Callers must not mutate
// Entry.Policy.Groups: it is shared with the snapshot.
type RecordedEntry struct {
	ClusterID string
	Entry     Entry
	Err       error
}

// Snapshot is an immutable policy state. The nil *Snapshot is "not loaded".
type Snapshot struct {
	loaded     bool
	revision   string
	unreadable error
	entries    map[string]RecordedEntry
	// kubectl is the kubectl section; kubectlErr is set when the
	// section, or the whole document, cannot be read — kubectl then fails
	// closed for everyone.
	kubectl    KubectlSettings
	kubectlErr error
	// signIn is who may sign in with UserGroups (sign_in.go);
	// signInErr is set like kubectlErr.
	signIn    SignInPolicy
	signInErr error
	// def is the hub-wide default (default.go), nil when none is set; defErr
	// is set when the field cannot be read — clusters without an entry are
	// then admin-only.
	def    *Policy
	defErr error
	// access is whom an administrator keeps out (access.go). Unlike the
	// others it opens when it cannot be read, so the Store carries the last
	// readable one over (publishLocked).
	access access
}

// errKubectlNotLoaded refuses kubectl access before the policy is read.
var errKubectlNotLoaded = fmt.Errorf("%w: the policy is not loaded", ErrInvalidKubectlPolicy)

// notLoadedSnapshot is the state before the first successful read.
var notLoadedSnapshot = &Snapshot{}

// emptySnapshot is the loaded state of a missing Secret: every key gets its
// built-in default, and kubectl its default section.
func emptySnapshot() *Snapshot {
	return &Snapshot{loaded: true, entries: map[string]RecordedEntry{}, kubectl: DefaultKubectlSettings(),
		signIn: SignInPolicy{Default: SignInAny, Users: map[string]SignInMode{}}, access: decodeAccess(nil)}
}

// snapshotFromSecret parses a Secret into a loaded snapshot; nil is a
// missing Secret. A document that does not parse yields a loaded, unreadable
// snapshot (admin-only for everyone), never an error: the read path must keep
// serving a fail-closed state.
func snapshotFromSecret(secret *corev1.Secret) *Snapshot {
	if secret == nil {
		return emptySnapshot()
	}
	snapshot := &Snapshot{loaded: true, revision: secret.ResourceVersion}
	doc, err := decodeDocument(secret.Data[DataKey])
	if err != nil {
		snapshot.unreadable = err
		snapshot.kubectlErr = err
		snapshot.signInErr = fmt.Errorf("%w: %v", ErrInvalidSignInPolicy, err)
		snapshot.access = access{err: err}
		return snapshot
	}
	snapshot.entries = make(map[string]RecordedEntry, len(doc.clusters))
	for id, raw := range doc.clusters {
		entry, entryErr := parseEntry(raw)
		snapshot.entries[id] = RecordedEntry{ClusterID: id, Entry: entry, Err: entryErr}
	}
	snapshot.kubectl, snapshot.kubectlErr = decodeKubectl(doc.extra[fieldKubectl])
	snapshot.signIn, snapshot.signInErr = decodeSignIn(doc.extra[fieldSignIn])
	snapshot.def, snapshot.defErr = decodeDefault(doc.extra[fieldDefault])
	snapshot.access = decodeAccess(doc.extra[fieldAccess])
	return snapshot
}

// Kubectl returns the kubectl section, or an error wrapping
// ErrInvalidKubectlPolicy when the policy is not loaded, the document is
// unreadable or the section is invalid — callers must then refuse kubectl
// access. The maps of the result are shared with the snapshot: read only.
func (s *Snapshot) Kubectl() (KubectlSettings, error) {
	if !s.Loaded() {
		return KubectlSettings{}, errKubectlNotLoaded
	}
	if s.kubectlErr != nil {
		return KubectlSettings{}, s.kubectlErr
	}
	return s.kubectl, nil
}

// ParseSnapshot is the loaded snapshot of a policy document as the store would
// read it from a Secret with that resourceVersion. Pure; for consumers that
// decide from a document they hold (and their tests).
func ParseSnapshot(revision string, document []byte) *Snapshot {
	return snapshotFromSecret(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: SecretName, ResourceVersion: revision},
		Data:       map[string][]byte{DataKey: document},
	})
}

// Loaded reports whether the policy has been read at least once.
func (s *Snapshot) Loaded() bool { return s != nil && s.loaded }

// Revision is the Secret resourceVersion the snapshot was built from; empty
// while not loaded and while the Secret does not exist. It is the opaque
// revision of the admin API's compare-and-swap.
func (s *Snapshot) Revision() string {
	if s == nil {
		return ""
	}
	return s.revision
}

// Unreadable returns the reason the loaded document is unreadable (wrapping
// ErrDocumentUnreadable), or nil.
func (s *Snapshot) Unreadable() error {
	if s == nil {
		return nil
	}
	return s.unreadable
}

// Lookup returns the recorded entry of clusterID, if the document has one.
func (s *Snapshot) Lookup(clusterID string) (RecordedEntry, bool) {
	if s == nil {
		return RecordedEntry{}, false
	}
	entry, ok := s.entries[clusterID]
	return entry, ok
}

// Entries lists every recorded entry, sorted by cluster id, including invalid
// ones and ones that match no catalog member (orphans are the caller's
// judgment: it owns the membership).
func (s *Snapshot) Entries() []RecordedEntry {
	if s == nil || len(s.entries) == 0 {
		return nil
	}
	out := make([]RecordedEntry, 0, len(s.entries))
	for _, entry := range s.entries {
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ClusterID < out[j].ClusterID })
	return out
}

// Effective is the policy that applies to a key and how it was derived.
type Effective struct {
	// Policy is what Decide evaluates for a non-admin.
	Policy Policy
	// Explicit: a valid entry of the key's current provider applies.
	Explicit bool
	// Invalid: an entry exists for the id but is invalid for this key (does
	// not decode, missing / unknown provider, agent provider on an id that is
	// not agent-shaped, unknown mode, empty groups), or the whole document is
	// unreadable. Policy is admin-only. Not set for an unreadable hub-wide
	// default: resetting the cluster's entry would change nothing.
	Invalid bool
	// Mismatched: a valid entry exists but was written for the other provider
	// (direct / agent collision on an rc-* id); it is ignored and Policy is
	// the default (DefaultFor) of the current provider.
	Mismatched bool
}

// Effective resolves the policy of key. Admin-only: a document or an entry this
// build cannot read, and a snapshot that is not loaded (Decide reports that as
// OutcomeNotLoaded before getting here). The default: no entry, or one written
// for the other provider. Else the entry's own.
func (s *Snapshot) Effective(key Key) Effective {
	if !s.Loaded() {
		return Effective{Policy: AdminOnly()}
	}
	if s.unreadable != nil {
		return Effective{Policy: AdminOnly(), Invalid: true}
	}
	recorded, ok := s.entries[key.ID]
	if !ok {
		return Effective{Policy: s.DefaultFor(key.Provider)}
	}
	if recorded.Err != nil || recorded.Entry.Validate(key.AgentShaped) != nil {
		return Effective{Policy: AdminOnly(), Invalid: true}
	}
	if recorded.Entry.Provider != key.Provider {
		return Effective{Policy: s.DefaultFor(key.Provider), Mismatched: true}
	}
	return Effective{Policy: recorded.Entry.Policy, Explicit: true}
}

// invalidIDs lists ids whose entries fail the key-independent checks, for the
// loud log on publication.
func (s *Snapshot) invalidIDs() []string {
	var ids []string
	for id, entry := range s.entries {
		if entry.Err != nil {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}
