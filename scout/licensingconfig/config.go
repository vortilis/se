// Package licensingconfig is the license's settings: the license file and its
// encryption, the cadences of the online checks and the expiry tick
// (SCOUT_LICENSE_*). The open core's config keeps only the generic switch
// config.Config.LicensingRequired (SCOUT_LICENSING_REQUIRED): every process
// that builds a license (hub.Extension.License — the main Scout, scout-pf and
// the kube-proxy) loads it from the process environment.
//
// Reading is lenient, as in the core: an unset, malformed or
// non-positive duration and an unset string keep the default, a malformed
// boolean or integer too. Validate refuses an expiry tick below 10s and clamps
// what must never be zero (the offline grace window, the file-revalidation
// floor). Everything is hidden in the Admins area (admin_vars_hidden_test.go).
package licensingconfig

import (
	"fmt"
	"time"

	"vortilis.com/vorpilot/internal/config"
)

// Config contains the settings of license verification and monitoring.
type Config struct {
	// WatchInterval is how often the license watcher checks the file for changes when
	// fsnotify has not reported any (default: 1h).
	//
	// It is a fallback DETECTOR, not a refresh: the tick compares a digest and does nothing
	// when the file has not moved. It cannot be removed —
	// fsnotify goes deaf silently on network filesystems, on exhausted watch descriptors,
	// and in rename storms — but at an hour a missed event costs an hour, not a license.
	// ENV: SCOUT_LICENSE_WATCH_INTERVAL
	WatchInterval time.Duration `json:"watch_interval"`

	// DebounceInterval - debounce for fsnotify events (default: 500ms).
	// ENV: SCOUT_LICENSE_DEBOUNCE_INTERVAL
	DebounceInterval time.Duration `json:"debounce_interval"`

	// EncryptionEnabled controls AES-256-GCM decryption of license files.
	// When true, the manager decrypts the file before parsing PEM. Default: true.
	//
	// A file that does not decrypt is REJECTED.
	// ENV: SCOUT_LICENSE_ENCRYPTION_ENABLED
	EncryptionEnabled bool `json:"encryption_enabled"`

	// SaltFilePath overrides the default salt file location (storage.key).
	// Default: "" (auto = same directory as the license file).
	// ENV: SCOUT_LICENSE_SALT_PATH
	SaltFilePath string `json:"salt_file_path"`

	// LicenseFilePath - path to the license file (default: empty, uses DefaultLicenseFilePath)
	// ENV: SCOUT_LICENSE_FILE_PATH
	LicenseFilePath string `json:"license_file_path"`

	// MountPath - path where K8s Secret is mounted (standalone mode).
	// When set, standalone mode reads the license from this path instead of the
	// default (LicenseFilePath).
	// Helm chart mounts scout-license Secret at this path.
	// Default: "" (not set, use the provider default path)
	// ENV: SCOUT_LICENSE_MOUNT_PATH
	MountPath string `json:"mount_path"`

	// RequestTimeout - HTTP request timeout for licensing platform calls (default: 15s).
	// A free key may take two of them, within the 40s Envoy gives the call: past that the
	// administrator sees Envoy's timeout instead of what to check.
	// ENV: SCOUT_LICENSE_REQUEST_TIMEOUT
	RequestTimeout time.Duration `json:"license_request_timeout"`

	// ValidationInterval - online validation interval (default: 48h)
	// ENV: SCOUT_LICENSE_VALIDATION_INTERVAL
	ValidationInterval time.Duration `json:"license_validation_interval"`

	// OfflineGraceDays - offline grace period in days (default: 14)
	// ENV: SCOUT_LICENSE_OFFLINE_GRACE_DAYS
	OfflineGraceDays int `json:"license_offline_grace_days"`

	// InvalidRetryInterval - fast re-validation cadence while the license
	// is in StateInvalid (offline grace exceeded), so a reconnect auto-recovers
	// within minutes instead of waiting the full ValidationInterval (~48h).
	// For a license the platform refused, and after a check without an answer
	// while the license is in force, it is only the first pause, which then
	// grows. 0 = disabled (falls back to ValidationInterval). Default: 2m.
	// ENV: SCOUT_LICENSE_INVALID_RETRY_INTERVAL
	InvalidRetryInterval time.Duration `json:"license_invalid_retry_interval"`

	// FileRevalidateMinInterval is the rate floor for online validations triggered by a
	// change to the license FILE (LicenseValidator.RevalidateNow, called by the watcher when
	// the certificate on disk is one this process never fetched).
	//
	// It paces whatever writes to the directory — a sync client, a backup agent, a shell
	// loop — none of which get bored. Without it a file changing in a loop
	// becomes a stream of requests to the licensing platform.
	// Default: 60s. ENV: SCOUT_LICENSE_FILE_REVALIDATE_MIN_INTERVAL
	FileRevalidateMinInterval time.Duration `json:"file_revalidate_min_interval"`

	// ExpiryTickInterval is the cadence of the tick goroutine that calls
	// Resolver.Manager().RecomputeState() to transition state across expiry
	// boundaries during offline / air-gapped sessions.
	// Default 1m; minimum 10s (enforced by Validate).
	// ENV: SCOUT_LICENSE_EXPIRY_TICK_INTERVAL
	ExpiryTickInterval time.Duration `json:"expiry_tick_interval"`

	// UIHidden keeps licensing out of the UI (default: false): the web UI hides
	// Admins area → License and every warning about the license. For deployments
	// where licensing means nothing to the users (such as a test rollout).
	// Presentation only: the license is checked and gives its seats exactly as
	// before; activating one needs the flag off for a while. It reaches the UI
	// in the diagnostics payload, beside the state
	// (licensing.DeploymentFlags → `uiHidden`), not in the later
	// LicenseStatus — that would let a license screen flash first.
	// ENV: SCOUT_LICENSE_UI_HIDDEN
	UIHidden bool `json:"ui_hidden"`
}

// DefaultOfflineGraceDays is the offline-grace window in days. Validate
// clamps to it and licensing.defaultOfflineGraceDays must agree — the manager
// keeps its own copy so an unwired setter still yields a ceiling.
const DefaultOfflineGraceDays = 14

// defaultFileRevalidateMinInterval is the rate floor for file-triggered
// validations. Validate clamps to it: a hand-built Config would otherwise
// start with a zero floor, i.e. none.
const defaultFileRevalidateMinInterval = 60 * time.Second

// minExpiryTick is the fastest expiry tick: faster ticks waste CPU for
// negligible gain.
const minExpiryTick = 10 * time.Second

// Default returns the default settings.
func Default() *Config {
	return &Config{
		WatchInterval:             1 * time.Hour,
		DebounceInterval:          500 * time.Millisecond,
		EncryptionEnabled:         true,
		RequestTimeout:            15 * time.Second,
		ValidationInterval:        48 * time.Hour,
		OfflineGraceDays:          DefaultOfflineGraceDays,
		InvalidRetryInterval:      2 * time.Minute,
		FileRevalidateMinInterval: defaultFileRevalidateMinInterval,
		ExpiryTickInterval:        1 * time.Minute,
	}
}

// Load reads the settings over the defaults, leniently (see the package
// comment). It does not validate.
//
// The "non-positive means unset" rule of the durations matters: a zero or
// negative interval would disable whatever it paces — a rate floor, a retry, a
// tick — and reading it from the environment must never be able to do that.
// The licensing platform's URL is build-tag-selected at compile time
// (licensing.PlatformURL): there is no runtime override.
func Load(env config.EnvSource) *Config {
	cfg := Default()
	for _, d := range []struct {
		key    string
		target *time.Duration
	}{
		{"SCOUT_LICENSE_WATCH_INTERVAL", &cfg.WatchInterval},
		{"SCOUT_LICENSE_DEBOUNCE_INTERVAL", &cfg.DebounceInterval},
		{"SCOUT_LICENSE_REQUEST_TIMEOUT", &cfg.RequestTimeout},
		{"SCOUT_LICENSE_VALIDATION_INTERVAL", &cfg.ValidationInterval},
		{"SCOUT_LICENSE_INVALID_RETRY_INTERVAL", &cfg.InvalidRetryInterval},
		{"SCOUT_LICENSE_FILE_REVALIDATE_MIN_INTERVAL", &cfg.FileRevalidateMinInterval},
		{"SCOUT_LICENSE_EXPIRY_TICK_INTERVAL", &cfg.ExpiryTickInterval},
	} {
		if value, err := env.Duration(d.key, 0); err == nil && value > 0 {
			*d.target = value
		}
	}
	for _, s := range []struct {
		key    string
		target *string
	}{
		{"SCOUT_LICENSE_SALT_PATH", &cfg.SaltFilePath},
		{"SCOUT_LICENSE_MOUNT_PATH", &cfg.MountPath},
		{"SCOUT_LICENSE_FILE_PATH", &cfg.LicenseFilePath},
	} {
		*s.target = env.String(s.key, *s.target)
	}
	for _, b := range []struct {
		key    string
		target *bool
	}{
		{"SCOUT_LICENSE_ENCRYPTION_ENABLED", &cfg.EncryptionEnabled},
		{"SCOUT_LICENSE_UI_HIDDEN", &cfg.UIHidden},
	} {
		if value, err := env.Bool(b.key, *b.target); err == nil {
			*b.target = value
		}
	}
	if days, err := env.Int("SCOUT_LICENSE_OFFLINE_GRACE_DAYS", cfg.OfflineGraceDays); err == nil {
		cfg.OfflineGraceDays = days
	}
	return cfg
}

// Validate refuses an expiry tick below 10s and clamps the two values that
// must never be zero; nil is accepted as nothing to check.
func (c *Config) Validate() error {
	if c == nil {
		return nil
	}
	if c.ExpiryTickInterval < minExpiryTick {
		return fmt.Errorf("SCOUT_LICENSE_EXPIRY_TICK_INTERVAL must be at least %s, got %s",
			minExpiryTick, c.ExpiryTickInterval)
	}
	// The offline-grace window is the ONLY bound on how long entitlement survives without
	// the platform confirming it, so a non-positive value cannot be allowed to mean
	// "unbounded".
	// Nor may a larger one stretch it: these days are what the license promises.
	// Clamped rather than rejected: a bad value must not stop a server from starting.
	if c.OfflineGraceDays <= 0 || c.OfflineGraceDays > DefaultOfflineGraceDays {
		c.OfflineGraceDays = DefaultOfflineGraceDays
	}
	// A zero floor is no floor, and the trigger for file-driven validations is whatever
	// writes to a directory. Not a guard against the environment — Load already ignores
	// non-positive durations — but against hand-built configs.
	if c.FileRevalidateMinInterval <= 0 {
		c.FileRevalidateMinInterval = defaultFileRevalidateMinInterval
	}
	return nil
}
