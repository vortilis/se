// grace_window_test.go pins the grace window to the days it is given.
//
// The point is narrow and worth stating, because it looks redundant next to
// manager_ceiling_test.go. Those tests drive the ceiling through the writers and prove the
// RULE — no access-granting state without passing it — using whatever window graceWindow
// returns. They would stay green if the window silently became an hour. This file is the
// other half: the VALUE.
package licensing

import (
	"testing"
	"time"
)

func TestGraceWindowIsDays(t *testing.T) {
	cases := []struct {
		days int
		want time.Duration
	}{
		{14, 14 * 24 * time.Hour}, // the default
		{1, 24 * time.Hour},
		{30, 30 * 24 * time.Hour},
	}
	for _, tc := range cases {
		if got := graceWindow(tc.days); got != tc.want {
			t.Errorf("graceWindow(%d) = %s, want %s", tc.days, got, tc.want)
		}
	}
}

// The ceiling falls exactly at graceWindow: checked a minute either side.
func TestOfflineCeiling_AtTheWindowsEdge(t *testing.T) {
	now := time.Now()
	data := &LicenseData{TTL: 3600}

	data.IssuedAt = now.Add(-graceWindow(7) + time.Minute)
	if offlineCeilingExceeded(data, 7, now) {
		t.Error("a license one minute inside the window was judged exceeded")
	}

	data.IssuedAt = now.Add(-graceWindow(7) - time.Minute)
	if !offlineCeilingExceeded(data, 7, now) {
		t.Error("a license one minute past the window was not judged exceeded")
	}
}
