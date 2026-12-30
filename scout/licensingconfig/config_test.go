// config_test.go verifies the license's settings: defaults, lenient reading
// (malformed and non-positive keep the default), Validate's refusal and
// clamps, and that every variable Load reads is hidden from the Admins area on
// purpose.
package licensingconfig

import (
	"strings"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/config"
)

func mapEnv(values map[string]string) config.EnvSource {
	return func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}
}

func TestLoad_DefaultsAreValid(t *testing.T) {
	cfg := Load(mapEnv(nil))
	if *cfg != *Default() {
		t.Fatalf("an empty environment = %+v, want the defaults", cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("defaults rejected: %v", err)
	}
	if !cfg.EncryptionEnabled || cfg.OfflineGraceDays != 14 || cfg.ExpiryTickInterval != time.Minute ||
		cfg.UIHidden {
		t.Fatalf("defaults = %+v", cfg)
	}
}

func TestLoad_UIHidden(t *testing.T) {
	for value, want := range map[string]bool{"true": true, "false": false, "maybe": false} {
		if got := Load(mapEnv(map[string]string{"SCOUT_LICENSE_UI_HIDDEN": value})).UIHidden; got != want {
			t.Errorf("SCOUT_LICENSE_UI_HIDDEN=%q: UIHidden %v, want %v", value, got, want)
		}
	}
}

func TestLoad_ExplicitValues(t *testing.T) {
	cfg := Load(mapEnv(map[string]string{
		"SCOUT_LICENSE_WATCH_INTERVAL":       "10m",
		"SCOUT_LICENSE_ENCRYPTION_ENABLED":   "false",
		"SCOUT_LICENSE_OFFLINE_GRACE_DAYS":   "3",
		"SCOUT_LICENSE_MOUNT_PATH":           "/etc/scout/license",
		"SCOUT_LICENSE_EXPIRY_TICK_INTERVAL": "30s",
	}))
	if cfg.WatchInterval != 10*time.Minute || cfg.EncryptionEnabled || cfg.OfflineGraceDays != 3 ||
		cfg.MountPath != "/etc/scout/license" || cfg.ExpiryTickInterval != 30*time.Second {
		t.Fatalf("explicit values = %+v", cfg)
	}
}

func TestLoad_IsLenient(t *testing.T) {
	cfg := Load(mapEnv(map[string]string{
		"SCOUT_LICENSE_WATCH_INTERVAL":       "often",
		"SCOUT_LICENSE_REQUEST_TIMEOUT":      "-5s",
		"SCOUT_LICENSE_ENCRYPTION_ENABLED":   "maybe",
		"SCOUT_LICENSE_OFFLINE_GRACE_DAYS":   "a week",
		"SCOUT_LICENSE_EXPIRY_TICK_INTERVAL": "0s",
	}))
	if *cfg != *Default() {
		t.Fatalf("malformed and non-positive values = %+v, want the defaults", cfg)
	}
}

func TestValidate(t *testing.T) {
	fast := Default()
	fast.ExpiryTickInterval = 9 * time.Second
	if err := fast.Validate(); err == nil || !strings.Contains(err.Error(), "SCOUT_LICENSE_EXPIRY_TICK_INTERVAL") {
		t.Fatalf("a 9s expiry tick: err = %v", err)
	}
	zero := Load(mapEnv(map[string]string{"SCOUT_LICENSE_OFFLINE_GRACE_DAYS": "0"}))
	zero.FileRevalidateMinInterval = 0
	if err := zero.Validate(); err != nil {
		t.Fatal(err)
	}
	if zero.OfflineGraceDays != DefaultOfflineGraceDays || zero.FileRevalidateMinInterval != defaultFileRevalidateMinInterval {
		t.Fatalf("zero grace window and floor must be clamped: %+v", zero)
	}
	long := Load(mapEnv(map[string]string{"SCOUT_LICENSE_OFFLINE_GRACE_DAYS": "100000"}))
	if err := long.Validate(); err != nil || long.OfflineGraceDays != DefaultOfflineGraceDays {
		t.Fatalf("a grace window longer than the license promises: %d days, %v", long.OfflineGraceDays, err)
	}
	var none *Config
	if err := none.Validate(); err != nil {
		t.Fatalf("nil: %v", err)
	}
}

func TestAdminVars_EveryReadVariableIsHidden(t *testing.T) {
	seen := map[string]bool{}
	Load(func(key string) (string, bool) {
		seen[key] = true
		return "", false
	})
	hidden := map[string]bool{}
	for _, block := range adminVarsHidden {
		for _, name := range block.names {
			hidden[name] = true
		}
	}
	for name := range seen {
		if !strings.HasPrefix(name, "SCOUT_LICENSE_") {
			t.Errorf("%s: licensingconfig reads only SCOUT_LICENSE_*", name)
		}
		if !hidden[name] {
			t.Errorf("%s is read but not listed in admin_vars_hidden_test.go", name)
		}
	}
	for name := range hidden {
		if !seen[name] {
			t.Errorf("%s is listed but Load does not read it", name)
		}
	}
}
