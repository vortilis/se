// Package updatecheck asks Vortilis once a day whether a newer version of the
// hub exists and keeps the answer: the newest release and announcements, which
// the UI shows administrators in one line at the top (GetSession). The hub's
// leader asks (checker.go), sending the hub's version and whether it has a
// license key, nothing that says which hub it is (client.go). The time and the
// answer live in a Secret, so a restart or a new leader does not ask again
// (store.go). What the answer may contain is checked here, not trusted
// (answer.go). A hub with an air-gapped license never asks, and
// scout.config.updateCheck: false turns the check off (config.go).
package updatecheck

import "vortilis.com/vorpilot/internal/config"

// EnvEnabled is the setting's variable (the chart's scout.config.updateCheck).
const EnvEnabled = "SCOUT_UPDATE_CHECK"

// Config is the check's setting.
type Config struct {
	// Enabled: the hub asks. Off, it neither asks nor shows an earlier answer.
	Enabled bool
}

// LoadConfig reads the setting strictly: a value that is no boolean stops the
// process rather than leave on what somebody meant to turn off.
func LoadConfig(env config.EnvSource) (Config, error) {
	enabled, err := env.Bool(EnvEnabled, true)
	if err != nil {
		return Config{}, err
	}
	return Config{Enabled: enabled}, nil
}
