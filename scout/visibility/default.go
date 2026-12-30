// default.go is the hub-wide default: who sees a cluster that has no entry of
// its own, stored under the document's top-level field "default":
//
//	{"default":{"mode":"groups","groups":["developers"]}}
//
// One policy for direct and agent clusters alike. Without the field the
// built-in defaults apply (DefaultPolicy). It is a top-level field for the
// reason kubectl.go gives: a replica of an older build keeps it byte for byte.
// Such a replica goes on deciding by the built-in defaults, which are wider
// for direct clusters: the installation guide says when that matters.
//
// A field this build cannot read, null and unknown members included, closes
// every cluster without an entry to non-admins. It never reads as "not set":
// a direct cluster would open to everyone.
package visibility

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

const fieldDefault = "default"

// ErrKubectlUnreadable refuses a write of the kubectl defaults into a kubectl
// section this build cannot read: rewriting it would drop every rule in it.
var ErrKubectlUnreadable = errors.New("the kubectl section of the visibility policy is unreadable")

// DefaultChange is one write of the defaults.
type DefaultChange struct {
	// Policy is the hub-wide default; nil goes back to the built-in ones.
	Policy *Policy
	// Kubectl is the kubectl rule of the clusters without a rule of their own,
	// for both providers; nil leaves the kubectl section alone.
	Kubectl *KubectlRule
}

type wireDefault struct {
	Mode   Mode     `json:"mode"`
	Groups []string `json:"groups,omitempty"`
}

// decodeDefault reads the field strictly; absent (nil raw) is nil.
func decodeDefault(raw json.RawMessage) (*Policy, error) {
	if raw == nil {
		return nil, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var wire wireDefault
	if err := decoder.Decode(&wire); err != nil {
		return nil, fmt.Errorf("%w: default: %v", ErrInvalidPolicy, err)
	}
	policy := Policy{Mode: wire.Mode, Groups: wire.Groups}
	if err := policy.Validate(); err != nil {
		return nil, fmt.Errorf("default: %w", err)
	}
	return &policy, nil
}

// encodeDefault is the raw field of a validated policy; nil for nil.
func encodeDefault(policy *Policy) (json.RawMessage, error) {
	if policy == nil {
		return nil, nil
	}
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(wireDefault{Mode: policy.Mode, Groups: policy.Groups})
	if err != nil {
		return nil, fmt.Errorf("encode the default visibility: %w", err)
	}
	return raw, nil
}

// Default is the stored hub-wide default: nil while an administrator has set
// none, an error wrapping ErrInvalidPolicy when the field cannot be read. The
// groups are shared with the snapshot: read only.
func (s *Snapshot) Default() (*Policy, error) {
	if s == nil {
		return nil, nil
	}
	return s.def, s.defErr
}

// DefaultFor is the policy of a cluster of provider without an entry of its
// own. Admin-only whenever the answer is not known: the policy is not loaded,
// the document or the field cannot be read, or the provider is unknown.
func (s *Snapshot) DefaultFor(provider Provider) Policy {
	known := provider == ProviderDirect || provider == ProviderAgent
	if !known || !s.Loaded() || s.unreadable != nil || s.defErr != nil {
		return AdminOnly()
	}
	if s.def != nil {
		return *s.def
	}
	return DefaultPolicy(provider)
}

// DefaultShows reports whether identity sees a cluster of provider that has no
// entry of its own.
func (s *Snapshot) DefaultShows(identity Identity, provider Provider) bool {
	return identity.Admin || allows(s.DefaultFor(provider), identity.Groups)
}

// SetDefault writes the hub-wide default and, when asked, the kubectl rule of
// both providers in one write, if the stored revision equals expectedRevision
// ("" = the Secret does not exist), and returns the new revision. One write
// because kubectl access is visibility AND the kubectl rule: between two, or
// after a failed second one, a change that opens clusters and narrows kubectl
// would give kubectl to everyone it opens them to. Everything else in the
// document is preserved, the visibility entries byte for byte. Errors:
// ErrInvalidPolicy, ErrInvalidKubectlPolicy, ErrKubectlUnreadable,
// ErrDocumentUnreadable, ErrRevisionMismatch, ErrDocumentTooLarge, or a
// wrapped API error. A change that alters nothing writes nothing.
func (s *Store) SetDefault(ctx context.Context, change DefaultChange, expectedRevision string) (string, error) {
	raw, err := encodeDefault(change.Policy)
	if err != nil {
		return "", err
	}
	if change.Kubectl != nil {
		if err := change.Kubectl.validate(); err != nil {
			return "", fmt.Errorf("%w: %v", ErrInvalidKubectlPolicy, err)
		}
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
	changed := doc.setExtra(fieldDefault, raw)
	if change.Kubectl != nil {
		section, sectionChanged, err := withKubectlDefaults(doc.extra[fieldKubectl], *change.Kubectl)
		if err != nil {
			return "", err
		}
		if sectionChanged {
			doc.extra[fieldKubectl] = section
			changed = true
		}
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

// setExtra stores raw as the top-level field name, or removes the field for a
// nil raw, and reports whether the document changed.
func (d *document) setExtra(name string, raw json.RawMessage) bool {
	existing, present := d.extra[name]
	switch {
	case raw == nil && !present, raw != nil && present && bytes.Equal(existing, raw):
		return false
	case raw == nil:
		delete(d.extra, name)
	default:
		d.extra[name] = raw
	}
	return true
}

// withKubectlDefaults is a raw kubectl section with rule as the default of
// both providers. The rules of the clusters and the lease settings stay.
func withKubectlDefaults(raw json.RawMessage, rule KubectlRule) (json.RawMessage, bool, error) {
	settings, err := decodeKubectl(raw)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrKubectlUnreadable, err)
	}
	if rule.equal(settings.Defaults[ProviderDirect]) && rule.equal(settings.Defaults[ProviderAgent]) {
		return raw, false, nil
	}
	settings.Defaults = map[Provider]KubectlRule{ProviderDirect: rule, ProviderAgent: rule}
	encoded, err := encodeKubectl(settings)
	if err != nil {
		return nil, false, err
	}
	return encoded, true, nil
}

// equal compares two rules, the groups in their order.
func (r KubectlRule) equal(other KubectlRule) bool {
	if r.Off != other.Off || r.Policy.Mode != other.Policy.Mode || len(r.Policy.Groups) != len(other.Policy.Groups) {
		return false
	}
	for i, group := range r.Policy.Groups {
		if other.Policy.Groups[i] != group {
			return false
		}
	}
	return true
}
