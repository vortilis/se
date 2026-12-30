// hwid_test.go covers the pieces of the air-gapped HWID binding that are not
// driven through validateAndApply (identity_test.go has those cases).
package licensing

import (
	"context"
	"errors"
	"testing"

	"vortilis.com/vorpilot/internal/enterprise/fingerprint"
)

func TestHWIDMatches(t *testing.T) {
	local := []string{"HWID-aaaa-bbbb-cccc-dddd-eeee-ffff", "HWID-1111-2222-3333-4444-5555-6666"}
	cases := []struct {
		hwid string
		want bool
	}{
		{"HWID-aaaa-bbbb-cccc-dddd-eeee-ffff", true},
		{"HWID-1111-2222-3333-4444-5555-6666", true}, // previous scheme
		{"HWID-9999-2222-3333-4444-5555-6666", false},
		{"hwid-AAAA-bbbb-cccc-dddd-eeee-ffff", true}, // typed by hand in another case
		{"  HWID-aaaa-bbbb-cccc-dddd-eeee-ffff\n", true},
		{"", false},
		{"   ", false},
	}
	for _, tc := range cases {
		if got := HWIDMatches(tc.hwid, local); got != tc.want {
			t.Errorf("HWIDMatches(%q) = %v, want %v", tc.hwid, got, tc.want)
		}
	}
	if HWIDMatches("", nil) {
		t.Error("empty HWID must not match an empty list")
	}
}

// bridgeFP reports a current and a previous vector, as a scheme-bump bridge build does.
type bridgeFP struct{ cur, prev fingerprint.Vector }

func (b *bridgeFP) Get(context.Context) (string, error)                   { return b.cur.DisplayID(), nil }
func (b *bridgeFP) GetVector(context.Context) (fingerprint.Vector, error) { return b.cur, nil }
func (b *bridgeFP) GetVectorPrev(context.Context) (*fingerprint.Vector, error) {
	return &b.prev, nil
}

func TestLocalHWIDs(t *testing.T) {
	cur := vec("1111aaaabbbbccccddddeeeeffff")
	prev := vec("1111222233334444555566667777")

	t.Run("current then previous scheme", func(t *testing.T) {
		mgr := newManagerWithProvider(&bridgeFP{cur: cur, prev: prev})
		ids, err := mgr.LocalHWIDs(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		want := []string{cur.DisplayID(), prev.DisplayID()}
		if len(ids) != 2 || ids[0] != want[0] || ids[1] != want[1] {
			t.Errorf("LocalHWIDs = %v, want %v", ids, want)
		}
		if ids[0][:5] != "HWID-" {
			t.Errorf("cluster DisplayID %q is not in the HWID-… form", ids[0])
		}
	})

	t.Run("a vector that names no hub is an error", func(t *testing.T) {
		mgr := newManagerWithProvider(scripted(scriptedResult{vec: vec("")}))
		if _, err := mgr.LocalHWIDs(context.Background()); !errors.Is(err, fingerprint.ErrNoIdentity) {
			t.Errorf("err = %v, want ErrNoIdentity", err)
		}
	})

	t.Run("an air-gapped license for the previous scheme survives", func(t *testing.T) {
		mgr := newManagerWithProvider(&bridgeFP{cur: cur, prev: prev})
		l := licenseBoundTo(fingerprint.Vector{})
		l.Plan, l.TTL, l.HWID = PlanServerPro, 0, prev.DisplayID()
		if err := mgr.validateAndApply(l, ModeStandalone); err != nil {
			t.Fatal(err)
		}
		if mgr.State() == StateInvalid {
			t.Errorf("State = %q, want a license for the previous scheme's HWID to survive", mgr.State())
		}
	})

	t.Run("an unreadable identity is retried on the tick and the license recovers", func(t *testing.T) {
		fp := &scriptedFP{results: []scriptedResult{
			{err: fingerprint.ErrNoIdentity}, {err: fingerprint.ErrNoIdentity}, // load + its one retry
			{vec: cur},
		}}
		mgr := newManagerWithProvider(fp)
		l := licenseBoundTo(fingerprint.Vector{})
		l.Plan, l.TTL, l.HWID = PlanServerPro, 0, cur.DisplayID()
		if err := mgr.validateAndApply(l, ModeStandalone); err != nil {
			t.Fatal(err)
		}
		if mgr.State() != StateInvalid || mgr.StatusMessage() != hwidUnavailableReason {
			t.Fatalf("after a failed read: state %q, message %q", mgr.State(), mgr.StatusMessage())
		}
		mgr.RecomputeState()
		if mgr.State() == StateInvalid || mgr.Data() == nil {
			t.Fatalf("tick did not recover the license once the HWID could be read: state %q", mgr.State())
		}
		if mgr.StatusMessage() != "" {
			t.Errorf("message %q left behind after recovery", mgr.StatusMessage())
		}
	})

	t.Run("a removed license is not brought back by a pending retry", func(t *testing.T) {
		fp := &scriptedFP{results: []scriptedResult{
			{err: fingerprint.ErrNoIdentity}, {err: fingerprint.ErrNoIdentity}, {vec: cur},
		}}
		mgr := newManagerWithProvider(fp)
		l := licenseBoundTo(fingerprint.Vector{})
		l.Plan, l.TTL, l.HWID = PlanServerPro, 0, cur.DisplayID()
		_ = mgr.validateAndApply(l, ModeStandalone)
		mgr.ForceState(nil, StateNoLicense) // Secret deleted / deactivated
		mgr.RecomputeState()
		if mgr.State() != StateNoLicense {
			t.Errorf("state %q, want the removed license to stay removed", mgr.State())
		}
	})
}
