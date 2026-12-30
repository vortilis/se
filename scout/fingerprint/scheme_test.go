// scheme_test.go covers the two-scheme bridge: what a build carries when
// it is NOT a bridge (the normal case), what changes when it is, and that a broken
// previous scheme never costs the current identity. One raw value feeds both
// schemes (buildIdentity).
//
// The bridge exists because bumping FPVersion re-hashes the identity of an unchanged
// cluster, and the platform cannot recompute what it never had inputs for.
package fingerprint

import (
	"testing"
)

// asBridge makes this look like a BRIDGE build — one carrying a previous scheme, derived
// from the current one and changed by edit.
func asBridge(t *testing.T, edit func(*scheme)) {
	t.Helper()
	prev := currentScheme
	prev.version = FPVersionPrev
	if edit != nil {
		edit(&prev)
	}
	orig := prevScheme
	prevScheme = func() *scheme { p := prev; return &p }
	t.Cleanup(func() { prevScheme = orig })
}

// Absence of a previous scheme is the NORMAL state, so it must be an ordinary answer
// rather than an error anywhere.
func TestPrevScheme_AbsentOutsideABridgeBuild(t *testing.T) {
	id, err := buildIdentity("ABC", nil)
	if err != nil {
		t.Fatalf("buildIdentity: %v", err)
	}
	if id.prev != nil {
		t.Errorf("prev = %+v on a non-bridge build, want nil", *id.prev)
	}
	if !id.current.IsIdentity() {
		t.Error("the current identity is lost")
	}
}

func TestPrevScheme_PresentInABridgeBuild(t *testing.T) {
	asBridge(t, nil)

	id, err := buildIdentity("ABC", nil)
	if err != nil {
		t.Fatalf("buildIdentity: %v", err)
	}
	if id.prev == nil {
		t.Fatal("prev is nil in a bridge build")
	}

	if id.prev.Version != FPVersionPrev {
		t.Errorf("prev.Version = %d, want %d", id.prev.Version, FPVersionPrev)
	}
	if id.current.Version != FPVersion {
		t.Errorf("current.Version = %d, want %d", id.current.Version, FPVersion)
	}

	// The hashes MUST differ, and that is the entire reason the bridge exists: the
	// version feeds the hash, so one hub looks like two to a platform that
	// only stores hashes.
	if id.prev.Signals[SigClusterUID] == id.current.Signals[SigClusterUID] {
		t.Error("the two schemes produced the same hash — the version is not reaching it")
	}
	// Same signal NAME though: the platform looks candidates up by name.
	if !id.prev.IsIdentity() || !id.current.IsIdentity() {
		t.Errorf("the two schemes disagree: prev %v, current %v", id.prev.Signals, id.current.Signals)
	}
}

// The bridge is not a precondition for being identified: a broken previous scheme never
// costs the current identity.
func TestBridgeBuild_PreviousSchemeFailureKeepsCurrent(t *testing.T) {
	asBridge(t, func(prev *scheme) { // the previous scheme makes nothing of the value
		prev.normalize = func(string) string { return "" }
	})

	id, err := buildIdentity("ABC", nil)
	if err != nil {
		t.Fatalf("a previous-scheme failure took the current identity down with it: %v", err)
	}
	if id.prev != nil {
		t.Error("prev is set although the previous scheme found no identity")
	}
	if !id.current.IsIdentity() {
		t.Error("the current identity is lost")
	}
}
