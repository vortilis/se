// vector_test.go covers the identity vector: normalization, hashing, the HWID form and the
// wire shape. The values a real hub gets are pinned by TestClusterProvider_IdentityGolden.
package fingerprint

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"  abc123\n":     "ABC123",
		"abc-def/my-hub": "ABC-DEF/MY-HUB",
		"   \t ":         "",
	} {
		if got := normalize(in); got != want {
			t.Errorf("normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHashSignal_DomainSeparation(t *testing.T) {
	same := currentScheme.hashSignal(SigClusterUID, "VALUE")
	if same != currentScheme.hashSignal(SigClusterUID, "VALUE") {
		t.Error("hashSignal is not deterministic for the same (name, value)")
	}
	// The signal's name and the scheme's version are part of the hashed message.
	if same == currentScheme.hashSignal("another_signal", "VALUE") {
		t.Error("the same value hashes identically under two signal names")
	}
	if same == (scheme{version: FPVersion + 1}).hashSignal(SigClusterUID, "VALUE") {
		t.Error("the same value hashes identically under two versions")
	}
}

func TestSchemeVector(t *testing.T) {
	v, err := currentScheme.vector(" abc/hub ")
	if err != nil {
		t.Fatal(err)
	}
	if v.Version != FPVersion || len(v.Signals) != 1 || v.Signals[SigClusterUID] != currentScheme.hashSignal(SigClusterUID, "ABC/HUB") {
		t.Errorf("vector = %+v, want version %d and the hash of the normalized value", v, FPVersion)
	}

	// Nothing to hash is no identity, never the hash of an empty string.
	for _, raw := range []string{"", " \n"} {
		if v, err := currentScheme.vector(raw); !errors.Is(err, ErrNoIdentity) {
			t.Errorf("vector(%q) = %v, %v; want ErrNoIdentity", raw, v, err)
		}
	}
}

func TestVector_IsIdentityAndDisplayID(t *testing.T) {
	for name, tc := range map[string]struct {
		signals  map[string]string
		identity bool
		hwid     string
	}{
		"a hub":          {map[string]string{SigClusterUID: "abcdef123456789012345678ffff"}, true, "HWID-abcd-ef12-3456-7890-1234-5678"},
		"exactly 24":     {map[string]string{SigClusterUID: "0123456789abcdef01234567"}, true, "HWID-0123-4567-89ab-cdef-0123-4567"},
		"a short hash":   {map[string]string{SigClusterUID: "0123456789abcdef0123456"}, true, ""},
		"an empty hash":  {map[string]string{SigClusterUID: ""}, false, ""},
		"another signal": {map[string]string{"another_signal": "abcdef123456789012345678ffff"}, false, ""},
		"no signals":     {map[string]string{}, false, ""},
		"no map":         {nil, false, ""},
	} {
		t.Run(name, func(t *testing.T) {
			v := Vector{Version: FPVersion, Signals: tc.signals}
			if got := v.IsIdentity(); got != tc.identity {
				t.Errorf("IsIdentity() = %v, want %v", got, tc.identity)
			}
			if got := v.DisplayID(); got != tc.hwid {
				t.Errorf("DisplayID() = %q, want %q", got, tc.hwid)
			}
		})
	}
}

// The platform and every installed certificate use this shape.
func TestVector_WireShape(t *testing.T) {
	const wire = `{"v":3,"s":{"cluster_uid":"abc"}}`
	var v Vector
	if err := json.Unmarshal([]byte(wire), &v); err != nil {
		t.Fatal(err)
	}
	if v.Version != 3 || v.Signals[SigClusterUID] != "abc" {
		t.Errorf("decoded %+v", v)
	}
	if raw, err := json.Marshal(v); err != nil || string(raw) != wire {
		t.Errorf("encoded %s, %v; want %s", raw, err, wire)
	}
}

func TestLogWarn_NilLoggerIsSafe(t *testing.T) {
	// Tests build identities without a logger; a warning must not panic there.
	logWarn(nil, "no logger attached: %d", 1)
}
