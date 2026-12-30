// kubectl.go is the kubectl access policy, kept in the same policy
// document as visibility under the top-level field "kubectl":
//
//	{"kubectl":{
//	   "defaults":{"direct":{"mode":"admin-only"},"agent":{"mode":"off"}},
//	   "clusters":{"<id>":{"provider":"direct","mode":"groups","groups":["a"]}},
//	   "leaseHours":24,"idleDays":30,"maxLifetimeDays":0,
//	   "leaseResetBefore":"2026-11-08T12:00:00Z","contextPrefix":"vp-",
//	   "leaseRenewal":{"default":"sign-in","users":{"a@example.com":"kubectl-use"}}}}
//
// "leaseRenewal" (lease_renewal.go) is written only when it says more than
// "sign-in for everyone": a replica of an older build, which refuses unknown
// fields, reads such a document as before.
//
// A top-level field and not a new field of each visibility entry: the document
// codec re-emits unknown top-level fields byte for byte, while a visibility
// write replaces a whole entry — a replica of an older build editing a
// cluster's visibility during a rolling upgrade would otherwise erase its
// kubectl rule.
//
// The decision is visibility AND the kubectl rule: kubectl never reaches a
// cluster the UI does not show. The rule has the visibility modes plus "off",
// which refuses everyone — admins included; the visibility
// modes keep the admin pass of Decide. Anything unknown or invalid in the
// section fails closed: no kubectl access at all until an admin rewrites it.
package visibility

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"
)

const fieldKubectl = "kubectl"

// DefaultKubectlContextPrefix starts the names of the contexts, clusters and
// user of every kubeconfig the hub hands out, so they rarely
// collide with the entries of the user's own kubeconfig they are merged into.
const DefaultKubectlContextPrefix = "vp-"

// kubectlContextPrefix bounds the prefix to characters every shell and
// kubeconfig tool takes in a context name; empty means no prefix. It starts
// with a letter or digit: a leading '-' would make every context name read as
// a flag (`kubectl config use-context -prod`).
var kubectlContextPrefix = regexp.MustCompile(`^([a-z0-9][a-z0-9._-]{0,15})?$`)

// Lease and expiry bounds of the kubectl section.
const (
	DefaultKubectlLeaseHours = 24
	MinKubectlLeaseHours     = 1
	MaxKubectlLeaseHours     = 30 * 24
	DefaultKubectlIdleDays   = 30
	MaxKubectlIdleDays       = 365
	MaxKubectlLifetimeDays   = 3650
)

// ErrInvalidKubectlPolicy marks a kubectl section or rule this build refuses.
var ErrInvalidKubectlPolicy = errors.New("invalid kubectl policy")

// KubectlModeOff refuses kubectl access to everyone, admins included.
const KubectlModeOff Mode = "off"

// KubectlRule is one kubectl rule: Off, or a visibility policy evaluated with
// the admin pass.
type KubectlRule struct {
	Off    bool
	Policy Policy
}

// KubectlClusterRule is a per-cluster override, stored with the provider it
// was written for (as visibility entries are).
type KubectlClusterRule struct {
	Provider Provider
	Rule     KubectlRule
}

// KubectlSettings is the kubectl section. Zero IdleDays or MaxLifetimeDays
// switch that expiry off; a zero LeaseResetBefore resets nothing; an empty
// ContextPrefix names kubeconfig entries without a prefix.
type KubectlSettings struct {
	Defaults         map[Provider]KubectlRule
	Clusters         map[string]KubectlClusterRule
	LeaseHours       int
	IdleDays         int
	MaxLifetimeDays  int
	LeaseResetBefore time.Time
	ContextPrefix    string
	// LeaseRenewal: whether kubectl use renews a user's live lease, by
	// default and per user (lease_renewal.go).
	LeaseRenewal LeaseRenewal
}

// DefaultKubectlSettings is the section of a document that has none:
// admin-only for both providers, a 24 h lease, 30 days of idleness, no
// absolute lifetime, the "vp-" prefix.
func DefaultKubectlSettings() KubectlSettings {
	return KubectlSettings{
		Defaults: map[Provider]KubectlRule{
			ProviderDirect: {Policy: AdminOnly()},
			ProviderAgent:  {Policy: AdminOnly()},
		},
		Clusters:      map[string]KubectlClusterRule{},
		LeaseHours:    DefaultKubectlLeaseHours,
		IdleDays:      DefaultKubectlIdleDays,
		ContextPrefix: DefaultKubectlContextPrefix,
		LeaseRenewal:  LeaseRenewal{Default: RenewalSignIn, Users: map[string]RenewalMode{}},
	}
}

// Lease is the lease length.
func (s KubectlSettings) Lease() time.Duration { return time.Duration(s.LeaseHours) * time.Hour }

// Idle is the idle expiry, zero when off.
func (s KubectlSettings) Idle() time.Duration { return time.Duration(s.IdleDays) * 24 * time.Hour }

// MaxLifetime is the absolute token lifetime, zero when off.
func (s KubectlSettings) MaxLifetime() time.Duration {
	return time.Duration(s.MaxLifetimeDays) * 24 * time.Hour
}

// Validate checks the whole section.
func (s KubectlSettings) Validate() error {
	if err := s.validateRules(); err != nil {
		return err
	}
	if !kubectlContextPrefix.MatchString(s.ContextPrefix) {
		return fmt.Errorf("%w: contextPrefix must be at most 16 characters of a-z, 0-9, '.', '_' and '-', starting with a letter or digit", ErrInvalidKubectlPolicy)
	}
	if err := s.LeaseRenewal.validate(); err != nil {
		return err
	}
	return s.validateDurations()
}

func (s KubectlSettings) validateRules() error {
	for _, provider := range []Provider{ProviderDirect, ProviderAgent} {
		rule, ok := s.Defaults[provider]
		if !ok {
			return fmt.Errorf("%w: default for %q is missing", ErrInvalidKubectlPolicy, provider)
		}
		if err := rule.validate(); err != nil {
			return fmt.Errorf("%w: default for %q: %v", ErrInvalidKubectlPolicy, provider, err)
		}
	}
	if len(s.Defaults) != 2 {
		return fmt.Errorf("%w: defaults name an unknown provider", ErrInvalidKubectlPolicy)
	}
	for id, rule := range s.Clusters {
		if id == "" {
			return fmt.Errorf("%w: empty cluster id", ErrInvalidKubectlPolicy)
		}
		if rule.Provider != ProviderDirect && rule.Provider != ProviderAgent {
			return fmt.Errorf("%w: cluster %q: unknown provider %q", ErrInvalidKubectlPolicy, id, rule.Provider)
		}
		if err := rule.Rule.validate(); err != nil {
			return fmt.Errorf("%w: cluster %q: %v", ErrInvalidKubectlPolicy, id, err)
		}
	}
	return nil
}

func (s KubectlSettings) validateDurations() error {
	if s.LeaseHours < MinKubectlLeaseHours || s.LeaseHours > MaxKubectlLeaseHours {
		return fmt.Errorf("%w: leaseHours must be between %d and %d", ErrInvalidKubectlPolicy, MinKubectlLeaseHours, MaxKubectlLeaseHours)
	}
	if s.IdleDays < 0 || s.IdleDays > MaxKubectlIdleDays {
		return fmt.Errorf("%w: idleDays must be between 0 (off) and %d", ErrInvalidKubectlPolicy, MaxKubectlIdleDays)
	}
	if s.MaxLifetimeDays < 0 || s.MaxLifetimeDays > MaxKubectlLifetimeDays {
		return fmt.Errorf("%w: maxLifetimeDays must be between 0 (off) and %d", ErrInvalidKubectlPolicy, MaxKubectlLifetimeDays)
	}
	return nil
}

func (r KubectlRule) validate() error {
	if r.Off {
		if r.Policy.Mode != "" || len(r.Policy.Groups) > 0 {
			return errors.New("off takes no policy")
		}
		return nil
	}
	return r.Policy.Validate()
}

// KubectlDecide is the kubectl decision for one identity and key: the
// visibility decision first, then the rule — the cluster's override when one
// was written for the key's current provider, else the provider's default.
// An unreadable kubectl section refuses everyone. Pure.
func KubectlDecide(identity Identity, snapshot *Snapshot, key Key) Outcome {
	visible := Decide(identity, snapshot, key)
	if !visible.Visible() {
		return visible
	}
	settings, err := snapshot.Kubectl()
	if err != nil {
		return OutcomeInvisible
	}
	rule := settings.ruleFor(key)
	if rule.Off {
		return OutcomeInvisible
	}
	if identity.Admin || allows(rule.Policy, identity.Groups) {
		return OutcomeVisible
	}
	return OutcomeInvisible
}

// ruleFor resolves the rule of key: a matching-provider override, else the
// provider's default (an override written for the other provider of a
// colliding rc-* id is ignored, as for visibility).
func (s KubectlSettings) ruleFor(key Key) KubectlRule {
	if override, ok := s.Clusters[key.ID]; ok && override.Provider == key.Provider {
		return override.Rule
	}
	if rule, ok := s.Defaults[key.Provider]; ok {
		return rule
	}
	return KubectlRule{Off: true}
}

// RuleFor is ruleFor for callers outside the package (the admin listing):
// the rule that applies and whether it is the cluster's own override.
func (s KubectlSettings) RuleFor(key Key) (rule KubectlRule, explicit bool) {
	if override, ok := s.Clusters[key.ID]; ok && override.Provider == key.Provider {
		return override.Rule, true
	}
	return s.ruleFor(key), false
}

// --- wire form --------------------------------------------------------------

type wireKubectlRule struct {
	Provider Provider `json:"provider,omitempty"`
	Mode     Mode     `json:"mode"`
	Groups   []string `json:"groups,omitempty"`
}

type wireKubectl struct {
	Defaults         map[Provider]wireKubectlRule `json:"defaults"`
	Clusters         map[string]wireKubectlRule   `json:"clusters"`
	LeaseHours       int                          `json:"leaseHours"`
	IdleDays         int                          `json:"idleDays"`
	MaxLifetimeDays  int                          `json:"maxLifetimeDays"`
	LeaseResetBefore string                       `json:"leaseResetBefore,omitempty"`
	// ContextPrefix is a pointer so an absent key (a section written before
	// the field) reads as the default while an empty string means no prefix.
	ContextPrefix *string `json:"contextPrefix,omitempty"`
	// LeaseRenewal is omitted for "sign-in for everyone" (lease_renewal.go).
	LeaseRenewal *wireLeaseRenewal `json:"leaseRenewal,omitempty"`
}

func ruleToWire(provider Provider, rule KubectlRule) wireKubectlRule {
	if rule.Off {
		return wireKubectlRule{Provider: provider, Mode: KubectlModeOff}
	}
	return wireKubectlRule{Provider: provider, Mode: rule.Policy.Mode, Groups: rule.Policy.Groups}
}

func ruleFromWire(wire wireKubectlRule) KubectlRule {
	if wire.Mode == KubectlModeOff {
		return KubectlRule{Off: true, Policy: Policy{Groups: wire.Groups}}
	}
	return KubectlRule{Policy: Policy{Mode: wire.Mode, Groups: wire.Groups}}
}

// encodeKubectl is the raw section of validated settings.
func encodeKubectl(settings KubectlSettings) (json.RawMessage, error) {
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	wire := wireKubectl{
		Defaults:        make(map[Provider]wireKubectlRule, len(settings.Defaults)),
		Clusters:        make(map[string]wireKubectlRule, len(settings.Clusters)),
		LeaseHours:      settings.LeaseHours,
		IdleDays:        settings.IdleDays,
		MaxLifetimeDays: settings.MaxLifetimeDays,
		ContextPrefix:   &settings.ContextPrefix,
		LeaseRenewal:    leaseRenewalToWire(settings.LeaseRenewal),
	}
	for provider, rule := range settings.Defaults {
		wire.Defaults[provider] = ruleToWire("", rule)
	}
	for id, rule := range settings.Clusters {
		wire.Clusters[id] = ruleToWire(rule.Provider, rule.Rule)
	}
	if !settings.LeaseResetBefore.IsZero() {
		wire.LeaseResetBefore = settings.LeaseResetBefore.UTC().Format(time.RFC3339Nano)
	}
	raw, err := json.Marshal(wire)
	if err != nil {
		return nil, fmt.Errorf("encode kubectl policy: %w", err)
	}
	return raw, nil
}

// decodeKubectl parses a raw section strictly (unknown fields refused) and
// validates it; absent (nil raw) is the default section.
func decodeKubectl(raw json.RawMessage) (KubectlSettings, error) {
	if raw == nil {
		return DefaultKubectlSettings(), nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var wire wireKubectl
	if err := decoder.Decode(&wire); err != nil {
		return KubectlSettings{}, fmt.Errorf("%w: %v", ErrInvalidKubectlPolicy, err)
	}
	if decoder.More() {
		return KubectlSettings{}, fmt.Errorf("%w: trailing data", ErrInvalidKubectlPolicy)
	}
	settings := KubectlSettings{
		Defaults:        make(map[Provider]KubectlRule, len(wire.Defaults)),
		Clusters:        make(map[string]KubectlClusterRule, len(wire.Clusters)),
		LeaseHours:      wire.LeaseHours,
		IdleDays:        wire.IdleDays,
		MaxLifetimeDays: wire.MaxLifetimeDays,
		ContextPrefix:   DefaultKubectlContextPrefix,
		LeaseRenewal:    leaseRenewalFromWire(wire.LeaseRenewal),
	}
	if wire.ContextPrefix != nil {
		settings.ContextPrefix = *wire.ContextPrefix
	}
	for provider, rule := range wire.Defaults {
		if rule.Provider != "" {
			return KubectlSettings{}, fmt.Errorf("%w: default for %q names a provider", ErrInvalidKubectlPolicy, provider)
		}
		settings.Defaults[provider] = ruleFromWire(rule)
	}
	for id, rule := range wire.Clusters {
		settings.Clusters[id] = KubectlClusterRule{Provider: rule.Provider, Rule: ruleFromWire(rule)}
	}
	if wire.LeaseResetBefore != "" {
		at, err := time.Parse(time.RFC3339Nano, wire.LeaseResetBefore)
		if err != nil {
			return KubectlSettings{}, fmt.Errorf("%w: leaseResetBefore: %v", ErrInvalidKubectlPolicy, err)
		}
		settings.LeaseResetBefore = at
	}
	if err := settings.Validate(); err != nil {
		return KubectlSettings{}, err
	}
	return settings, nil
}

// removeKubectlClusters drops the overrides of clusterIDs from a raw section
// where they were written for provider (empty: for any). It reports the new
// raw section and whether it changed; an unreadable section is left alone (an
// admin must rewrite it).
func removeKubectlClusters(raw json.RawMessage, clusterIDs []string, provider Provider) (json.RawMessage, bool) {
	if raw == nil || len(clusterIDs) == 0 {
		return raw, false
	}
	settings, err := decodeKubectl(raw)
	if err != nil {
		return raw, false
	}
	before := len(settings.Clusters)
	for _, id := range clusterIDs {
		if override, ok := settings.Clusters[id]; ok && (provider == "" || override.Provider == provider) {
			delete(settings.Clusters, id)
		}
	}
	if len(settings.Clusters) == before {
		return raw, false
	}
	encoded, err := encodeKubectl(settings)
	if err != nil {
		return raw, false
	}
	return encoded, true
}
