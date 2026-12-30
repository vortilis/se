// manager_maxusers_test.go tests LicenseManager.EntitledSeats: the certificate's seats while
// the license is in force, nothing otherwise, the MaxMachines fallback, and an explicit zero
// (unlimited) winning over it.
package licensing

import "testing"

func TestEntitledSeats(t *testing.T) {
	seats := func(n int) *int { return &n }
	cases := []struct {
		name     string
		state    LicenseState
		data     *LicenseData
		seats    int
		entitled bool
	}{
		{"no license", StateNoLicense, nil, 0, false},
		{"in force without data", StateActive, nil, 0, false},
		// A cluster is ONE device (MaxMachines=1) serving MANY users.
		{"the user limit, not the device cap", StateActive, &LicenseData{MaxMachines: 1, MaxUsers: seats(20)}, 20, true},
		// Minted before the split: the single number served as both.
		{"a certificate without a user limit", StateActive, &LicenseData{MaxMachines: 20}, 20, true},
		// Explicit 0 must not fall back to the device cap.
		{"explicitly unlimited", StateActive, &LicenseData{MaxMachines: 5, MaxUsers: seats(0)}, 0, true},
		{"in the 14 days after the end", StateExpired, &LicenseData{MaxUsers: seats(20)}, 20, true},
		{"not in force", StateInvalid, &LicenseData{MaxUsers: seats(20)}, 0, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mgr := &LicenseManager{state: c.state, current: c.data}
			if got, entitled := mgr.EntitledSeats(); got != c.seats || entitled != c.entitled {
				t.Errorf("EntitledSeats() = %d, %v; want %d, %v", got, entitled, c.seats, c.entitled)
			}
		})
	}
}
