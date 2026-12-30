// license_active_test.go covers what the license answers the caller
// credential with (Active, read by impersonationconfig), and the seats and the lost-license flag
// the hub reads from it:
//   - a hub acts as its callers with a license and without
//     one: answering "no" would send their requests to the
//     clusters under the hub's own rights;
//   - no licensing at all entitles nobody.
package hub

import (
	"testing"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/enterprise/licensing"
)

func TestLicensingLicense_ActiveSeatsAndLost(t *testing.T) {
	cases := map[string]struct {
		manager *licensing.LicenseManager
		active  bool
		seats   int
		lost    bool
	}{
		"a license in force": {licensing.NewSeatCappedManagerForTest(licensing.PlanServerStd, 25), true, 25, false},
		"unlimited seats":    {licensing.NewSeatCappedManagerForTest(licensing.PlanServerPro, 0), true, 0, false},
		"a refused license":  {licensing.NewInactiveManagerForTest(licensing.PlanServerStd), true, licensing.FreeSeats, true},
		"never entered":      {licensing.NewLicenseManager("/nonexistent", licensing.ModeStandalone, licensing.EncryptionConfig{}, nil), true, licensing.FreeSeats, false},
		"licensing off":      {nil, false, licensing.FreeSeats, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			license := &licensingLicense{
				deps: licensingDeps{manager: tc.manager, resolver: licensing.NewResolver(tc.manager, licensing.ModeStandalone, nil)},
				cfg:  app.DefaultConfig(),
			}
			if license.Active() != tc.active || license.seats() != tc.seats || license.MaxUsers() != tc.seats || license.lost() != tc.lost {
				t.Fatalf("active %v, seats %d, max users %d, lost %v; want %v, %d, %v",
					license.Active(), license.seats(), license.MaxUsers(), license.lost(), tc.active, tc.seats, tc.lost)
			}
		})
	}
	// Wire hands the method value of a nil license (none built) to the
	// Impersonator and the session service: it must answer, and never "unlimited".
	var none *licensingLicense
	if none.Active() || licenseActive(none) || licenseActive(nil) || none.seats() != licensing.FreeSeats || none.lost() {
		t.Fatal("no license must entitle nobody and give no more than the free seats")
	}
}
