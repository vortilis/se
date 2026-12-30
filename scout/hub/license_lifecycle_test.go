// license_lifecycle_test.go covers the license's background work:
// each role starts what it runs, Stop waits for
// all of it — the expiry tick included — the license is single-use, and the tick
// clamps a zero interval instead of panicking in time.NewTicker.
package hub

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/licensing"
	"vortilis.com/vorpilot/internal/enterprise/licensingconfig"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
)

// isolatedLicensing is a licensed config and license settings whose license
// files live in the test's temporary directory, so no test reads (or salts) a
// license file of the host. The settings are also set in the process
// environment, which Extension.License reads.
func isolatedLicensing(t *testing.T, role config.ProcessRole) (*config.Config, licensingconfig.Config) {
	t.Helper()
	cfg := app.DefaultConfig()
	cfg.ProcessRole = role
	cfg.LicensingRequired = true
	// Every variable licensingconfig reads is set, so nothing comes from the
	// developer's shell: the files and the salt in temp dirs, the rest empty
	// (the defaults).
	for _, key := range []string{
		"SCOUT_LICENSE_WATCH_INTERVAL", "SCOUT_LICENSE_DEBOUNCE_INTERVAL", "SCOUT_LICENSE_REQUEST_TIMEOUT",
		"SCOUT_LICENSE_VALIDATION_INTERVAL", "SCOUT_LICENSE_INVALID_RETRY_INTERVAL",
		"SCOUT_LICENSE_FILE_REVALIDATE_MIN_INTERVAL", "SCOUT_LICENSE_EXPIRY_TICK_INTERVAL",
		"SCOUT_LICENSE_MOUNT_PATH", "SCOUT_LICENSE_OFFLINE_GRACE_DAYS",
	} {
		t.Setenv(key, "")
	}
	t.Setenv("SCOUT_LICENSE_ENCRYPTION_ENABLED", "false")
	t.Setenv("SCOUT_LICENSE_SALT_PATH", filepath.Join(t.TempDir(), "storage.key"))
	t.Setenv("SCOUT_LICENSE_FILE_PATH", filepath.Join(t.TempDir(), "hub.license"))
	return cfg, *licensingconfig.Load(config.ProcessEnv())
}

func TestLicensingLicense_StartStopByRole(t *testing.T) {
	cases := []struct {
		role config.ProcessRole
		want []string
	}{
		// No leader election, default role: the validator runs here.
		{config.ProcessRoleDefault, []string{"LicenseWatcher", "LicenseValidator"}},
		// A consumer role writes no license: no validator, the read-only
		// observer asks the platform instead.
		{pfconfig.Role, []string{"LicenseWatcher", "license observer"}},
	}
	for _, tc := range cases {
		t.Run(string(tc.role), func(t *testing.T) {
			cfg, settings := isolatedLicensing(t, tc.role)
			license := newLicensingLicense(hubLicenseDeps{LicenseDeps: app.LicenseDeps{Config: cfg, Log: quietLogger(t)}}, settings)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			license.Start(ctx)
			license.Start(ctx) // a second Start runs nothing more
			var got []string
			for _, s := range license.stops {
				got = append(got, s.name)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("started %v, want %v", got, tc.want)
			}
			tickDone := license.tickDone
			stopped := make(chan struct{})
			go func() {
				license.Stop()
				license.Stop()
				close(stopped)
			}()
			select {
			case <-stopped:
			case <-time.After(5 * time.Second):
				t.Fatal("Stop did not return: a component did not exit")
			}
			select {
			case <-tickDone:
			default:
				t.Fatal("the expiry tick is still running after Stop")
			}
			license.Start(ctx) // after Stop: single-use, nothing starts again
			if license.stops != nil || license.run != licenseStopped {
				t.Fatalf("Start after Stop ran %d components, state %v", len(license.stops), license.run)
			}
		})
	}
}

func TestLicensingLicense_StopBeforeStartDisablesIt(t *testing.T) {
	cfg, settings := isolatedLicensing(t, config.ProcessRoleDefault)
	license := newLicensingLicense(hubLicenseDeps{LicenseDeps: app.LicenseDeps{Config: cfg, Log: quietLogger(t)}}, settings)
	license.Stop()
	license.Start(context.Background())
	if license.run != licenseStopped || license.cancel != nil {
		t.Fatal("Start after Stop started the license")
	}
}

// A hand-rolled config leaves ExpiryTickInterval at zero; the tick must clamp it
// to the documented default rather than panic, and stop with its context.
func TestExpiryStateTick_ClampsZeroIntervalAndStops(t *testing.T) {
	if got, want := defaultExpiryTickInterval, licensingconfig.Default().ExpiryTickInterval; got != want {
		t.Fatalf("defaultExpiryTickInterval = %v, want the documented default %v", got, want)
	}
	resolver := licensing.NewResolver(nil, licensing.ModeStandalone, nil)
	for _, interval := range []time.Duration{0, -time.Second} {
		ctx, cancel := context.WithCancel(context.Background())
		done := startExpiryStateTick(ctx, resolver, interval, quietLogger(t))
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("interval %v: the tick did not stop with its context", interval)
		}
	}
	// It ticks for a license that is not in force too: one whose cluster
	// identity could not be read at start gets its retry only here.
	mgr := licensing.NewLicenseManager("/nonexistent", licensing.ModeStandalone, licensing.EncryptionConfig{}, nil)
	ended := &licensing.LicenseData{Plan: licensing.PlanServerStd, TTL: 86400, IssuedAt: time.Now(), Expiry: time.Now().Add(time.Hour)}
	mgr.ForceState(ended, licensing.StateInvalid)
	ctx, cancel := context.WithCancel(context.Background())
	done := startExpiryStateTick(ctx, licensing.NewResolver(mgr, licensing.ModeStandalone, nil), 5*time.Millisecond, quietLogger(t))
	for deadline := time.Now().Add(2 * time.Second); !mgr.IsActive(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the tick skipped a license that was not in force")
		}
	}
	cancel()
	<-done
	// No resolver, no tick: the done channel is closed at once.
	select {
	case <-startExpiryStateTick(context.Background(), nil, 0, quietLogger(t)):
	default:
		t.Fatal("a tick without a resolver must report done at once")
	}
}
