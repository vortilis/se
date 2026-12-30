// scheme.go defines the identity SCHEME — everything that determines the signal's
// hash — and the pair of schemes a bridge build carries.
//
// Why a scheme is a thing at all: bumping FPVersion re-hashes the identity of a
// cluster that has not changed, because the version is part of the hashed message. The
// platform stores only hashes and never saw the raw value, so it cannot migrate
// them; a lookup after the bump returns zero candidates and every hub reads as
// brand new.
//
// The hub is therefore the only party that can bridge the two schemes, by
// presenting itself under both at once. A bridge build, the one that bumps FPVersion,
// does exactly that; every other build carries one scheme and prevScheme() is nil.
//
// What the bridge gives today: an air-gapped license issued for the previous HWID stays
// valid (licensing/hwid.go). The platform does not read the previous vector, so online
// hubs activate their key once more after a bump, unless it learns to first.
//
// Version 3 had no bridge: hubs of version 2 activate their key once more.
package fingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// scheme is everything that decides what the identity hashes to. normalize is a field
// because it belongs to the scheme: changing it changes every hash and is itself a reason
// to bump, while the previous scheme must keep the old rule to stay reproducible.
type scheme struct {
	version   int
	normalize func(string) string
}

// currentScheme is what this build hashes with.
var currentScheme = scheme{version: FPVersion, normalize: normalize}

// prevScheme returns the previous scheme, or nil when this is not a bridge build.
//
// Nil is the NORMAL answer, so callers must handle it rather than treat it as a
// failure.
//
// The bump that makes a build a bridge returns the old scheme here: a copy of
// currentScheme with version FPVersionPrev and whatever else that bump changed.
//
// A var rather than a plain func: it is the seam through which tests make a build
// look like a bridge one. Production never reassigns it.
var prevScheme = func() *scheme { return nil }

// normalize canonicalizes the raw value before hashing. The upper case is part of the
// scheme: every installed license is bound to a hash made with it.
func normalize(v string) string {
	return strings.ToUpper(strings.TrimSpace(v))
}

// hashSignal derives the hash of a signal. The message binds the schema version and the
// signal name alongside the value, so the same string under two names — or under two
// schema versions — never collides.
//
// A plain SHA-256, no salt: the hash is not there to hide the value from guessing. The
// value carries the random UID of a cluster, which nobody can enumerate.
func (s scheme) hashSignal(name, normalized string) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%d|%s|%s", s.version, name, normalized))
	return hex.EncodeToString(sum[:])
}

// vector hashes the raw value of cluster_uid under this scheme.
//
// Emptiness is judged AFTER normalize, and nothing left is ErrNoIdentity, never the hash
// of an empty string: that one would be the same for every hub on earth.
func (s scheme) vector(raw string) (Vector, error) {
	v := s.normalize(raw)
	if v == "" {
		return Vector{}, ErrNoIdentity
	}
	return Vector{Version: s.version, Signals: map[string]string{SigClusterUID: s.hashSignal(SigClusterUID, v)}}, nil
}

// identity is this hub under the current scheme, plus — in a bridge build only — the same
// raw value under the previous one. The pair travels and caches together because both
// halves must come from a single read.
type identity struct {
	current Vector
	prev    *Vector
}

// buildIdentity hashes one raw value under every active scheme.
//
// A previous-scheme failure must not cost the caller its current identity.
func buildIdentity(raw string, log *logpkg.Logger) (identity, error) {
	current, err := currentScheme.vector(raw)
	if err != nil {
		return identity{}, err
	}
	id := identity{current: current}
	if prev := prevScheme(); prev != nil {
		pv, perr := prev.vector(raw)
		if perr != nil {
			logWarn(log, "fingerprint: previous-scheme vector unavailable, sending current only: %v", perr)
		} else {
			id.prev = &pv
		}
	}
	return id, nil
}
