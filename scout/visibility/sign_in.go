// sign_in.go is who may sign in to a hub with UserGroups, the
// "signIn" section of the policy document:
//
//	"signIn":{"default":"object-required","users":{"breakglass@example.com":"any"}}
//
// "any": everyone the identity provider lets in, with their object's groups
// when they have one. "object-required": only users with a UserGroups object
// — for an identity provider that sends no groups, the objects are then the
// list of who may sign in. The default applies to every user without an entry;
// an entry is the admin's choice for one user (an administrator who must get in
// without an object, or the few users who need one). An entry does not shield
// a user from an object the reconciler writes for them: an invalid one still
// refuses the user. Users are keyed like the lease renewal's: trimmed, lower
// case.
//
// The section only matters with UserGroups on (the guard has no objects to
// look for otherwise). It is written only when it says more than "any for
// everyone", and an older replica keeps it as an unknown top-level field. A
// section that does not decode refuses every user without an object (fail
// closed); the Secret can be fixed with kubectl.
package visibility

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const fieldSignIn = "signIn"

// SignInMode is whether a user needs a UserGroups object to sign in.
type SignInMode string

// Sign-in modes.
const (
	SignInAny            SignInMode = "any"
	SignInObjectRequired SignInMode = "object-required"
)

// Bounds of the per-user entries.
const (
	MaxSignInUsers       = 10000
	maxSignInUserLength  = 320
	signInNotLoadedError = "the policy is not loaded"
)

// ErrInvalidSignInPolicy marks a sign-in section this build refuses.
var ErrInvalidSignInPolicy = errors.New("invalid sign-in policy")

// SignInPolicy is the default mode and the per-user ones.
type SignInPolicy struct {
	// Default is the mode of a user without an entry; empty is any.
	Default SignInMode
	// Users maps a normalized user name (NormalizeSignInUser) to its mode.
	Users map[string]SignInMode
}

// NormalizeSignInUser is the key of a user name: trimmed, lower case.
func NormalizeSignInUser(user string) string { return strings.ToLower(strings.TrimSpace(user)) }

// ModeFor is user's mode: its entry, else the default.
func (p SignInPolicy) ModeFor(user string) SignInMode {
	if mode, ok := p.Users[NormalizeSignInUser(user)]; ok {
		return mode
	}
	if p.Default == "" {
		return SignInAny
	}
	return p.Default
}

// RequiresObject reports whether user may sign in only with a UserGroups object.
func (p SignInPolicy) RequiresObject(user string) bool {
	return p.ModeFor(user) == SignInObjectRequired
}

// isDefault reports the "any for everyone" value, which is not written.
func (p SignInPolicy) isDefault() bool {
	return (p.Default == "" || p.Default == SignInAny) && len(p.Users) == 0
}

func validSignInMode(mode SignInMode) bool {
	return mode == SignInAny || mode == SignInObjectRequired
}

// Validate checks the modes and the per-user entries.
func (p SignInPolicy) Validate() error {
	if p.Default != "" && !validSignInMode(p.Default) {
		return fmt.Errorf("%w: default %q is neither %q nor %q", ErrInvalidSignInPolicy, p.Default, SignInAny, SignInObjectRequired)
	}
	if len(p.Users) > MaxSignInUsers {
		return fmt.Errorf("%w: more than %d users", ErrInvalidSignInPolicy, MaxSignInUsers)
	}
	for user, mode := range p.Users {
		if user == "" || len(user) > maxSignInUserLength || user != NormalizeSignInUser(user) {
			return fmt.Errorf("%w: user %q must be a trimmed lower-case name of at most %d characters", ErrInvalidSignInPolicy, user, maxSignInUserLength)
		}
		if !validSignInMode(mode) {
			return fmt.Errorf("%w: mode %q of %q is neither %q nor %q", ErrInvalidSignInPolicy, mode, user, SignInAny, SignInObjectRequired)
		}
	}
	return nil
}

// wireSignIn is the stored form.
type wireSignIn struct {
	Default SignInMode            `json:"default,omitempty"`
	Users   map[string]SignInMode `json:"users,omitempty"`
}

// decodeSignIn reads the section strictly; absent is "any for everyone".
func decodeSignIn(raw json.RawMessage) (SignInPolicy, error) {
	if raw == nil {
		return SignInPolicy{Default: SignInAny, Users: map[string]SignInMode{}}, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var wire wireSignIn
	if err := decoder.Decode(&wire); err != nil {
		return SignInPolicy{}, fmt.Errorf("%w: %v", ErrInvalidSignInPolicy, err)
	}
	if decoder.More() {
		return SignInPolicy{}, fmt.Errorf("%w: trailing data", ErrInvalidSignInPolicy)
	}
	policy := SignInPolicy{Default: wire.Default, Users: make(map[string]SignInMode, len(wire.Users))}
	if policy.Default == "" {
		policy.Default = SignInAny
	}
	for user, mode := range wire.Users {
		policy.Users[user] = mode
	}
	if err := policy.Validate(); err != nil {
		return SignInPolicy{}, err
	}
	return policy, nil
}

// encodeSignIn is the stored form of a valid policy; nil for the default,
// which is not written.
func encodeSignIn(policy SignInPolicy) (json.RawMessage, error) {
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	if policy.isDefault() {
		return nil, nil
	}
	wire := wireSignIn{Default: policy.Default, Users: make(map[string]SignInMode, len(policy.Users))}
	for user, mode := range policy.Users {
		wire.Users[user] = mode
	}
	raw, err := json.Marshal(wire)
	if err != nil {
		return nil, fmt.Errorf("encode sign-in policy: %w", err)
	}
	return raw, nil
}

// SignIn returns the sign-in section, or an error wrapping
// ErrInvalidSignInPolicy when the policy is not loaded, the document is
// unreadable or the section is invalid — the guard then refuses every user
// without a UserGroups object. The map of the result is shared with the
// snapshot: read only.
func (s *Snapshot) SignIn() (SignInPolicy, error) {
	if !s.Loaded() {
		return SignInPolicy{}, fmt.Errorf("%w: %s", ErrInvalidSignInPolicy, signInNotLoadedError)
	}
	if s.signInErr != nil {
		return SignInPolicy{}, s.signInErr
	}
	return s.signIn, nil
}

// SetSignIn replaces the sign-in section with compare-and-swap on the
// document's revision, and returns the new revision; the default removes the
// section.
func (s *Store) SetSignIn(ctx context.Context, policy SignInPolicy, expectedRevision string) (string, error) {
	raw, err := encodeSignIn(policy)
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
	existing, present := doc.extra[fieldSignIn]
	switch {
	case raw == nil && !present, raw != nil && present && string(existing) == string(raw):
		return revision, nil
	case raw == nil:
		delete(doc.extra, fieldSignIn)
	default:
		doc.extra[fieldSignIn] = raw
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
