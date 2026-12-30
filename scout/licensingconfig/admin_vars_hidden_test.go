// admin_vars_hidden_test.go lists every variable licensingconfig reads that the
// Admins area does not show — all of them — one reason per block, the same rule
// the registry follows (adminvars): the completeness test fails on a
// new variable until somebody decides whether it is shown.
package licensingconfig

var adminVarsHidden = []struct {
	reason string
	names  []string
}{
	{"secret, key material or a file path", []string{
		"SCOUT_LICENSE_MOUNT_PATH", "SCOUT_LICENSE_SALT_PATH",
		"SCOUT_LICENSE_FILE_PATH",
	}},
	{"keeps licensing out of the UI: listing it on an admin page would defeat it", []string{
		"SCOUT_LICENSE_UI_HIDDEN",
	}},
	{"license checks", []string{
		"SCOUT_LICENSE_DEBOUNCE_INTERVAL", "SCOUT_LICENSE_ENCRYPTION_ENABLED", "SCOUT_LICENSE_EXPIRY_TICK_INTERVAL",
		"SCOUT_LICENSE_FILE_REVALIDATE_MIN_INTERVAL", "SCOUT_LICENSE_WATCH_INTERVAL",
		"SCOUT_LICENSE_INVALID_RETRY_INTERVAL", "SCOUT_LICENSE_OFFLINE_GRACE_DAYS",
		"SCOUT_LICENSE_REQUEST_TIMEOUT", "SCOUT_LICENSE_VALIDATION_INTERVAL",
	}},
}
