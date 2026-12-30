// grace_default_test.go pins that the manager's own offline-grace ceiling is
// the settings' default: a manager whose setter was never wired must still
// stop entitlement after the same window an operator gets by default.
package licensing

import (
	"testing"

	"vortilis.com/vorpilot/internal/enterprise/licensingconfig"
)

func TestDefaultOfflineGraceDays_MatchesTheSettingsDefault(t *testing.T) {
	if defaultOfflineGraceDays != licensingconfig.DefaultOfflineGraceDays {
		t.Fatalf("manager default %d days, settings default %d days", defaultOfflineGraceDays, licensingconfig.DefaultOfflineGraceDays)
	}
}
