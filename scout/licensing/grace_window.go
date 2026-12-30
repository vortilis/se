// grace_window.go: the length of the offline-grace window.
package licensing

import "time"

// graceWindow converts the configured grace, in days, into the duration the ceiling
// measures against. Callers pass licensingconfig.Config.OfflineGraceDays (default 14);
// the non-positive case never reaches here: offlineCeilingExceeded rejects it first.
func graceWindow(graceDays int) time.Duration {
	return time.Duration(graceDays) * 24 * time.Hour
}
