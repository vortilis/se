// validator_ratefloor_test.go covers two properties of LicenseValidator: a
// file change may ask for a validation, and that request is bounded.
//
// The bound is not a nicety. The trigger is a FILE CHANGE, and anything that writes to the
// license directory — a sync client, a backup agent, a shell loop — produces those without
// getting bored. The fsnotify debounce collapses a burst; only the floor bounds a stream.
package licensing

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A transient failure keeps every arm on the same path: the call is counted, offline grace
// absorbs it, and nothing is written. The floor is what these tests measure.
var errTransientForTest = errors.New("connection refused")

// rateFloorValidator builds a validator whose provider always fails transiently, so each
// call is counted and nothing is written. The floor is what the test measures, not the
// outcome of validating.
func rateFloorValidator(t *testing.T, floor time.Duration) (*LicenseValidator, *mockOnlineProvider) {
	t.Helper()
	data := activeLicense()
	data.TTL = 3600
	provider := &mockOnlineProvider{validateErr: errTransientForTest}
	v, _ := newTestValidator(t, data, provider, 7)
	v.config.FileRevalidateMinInterval = floor
	return v, provider
}

func TestValidator_FileRevalidationRateFloor(t *testing.T) {
	v, provider := rateFloorValidator(t, time.Hour)

	for range 10 {
		v.RevalidateNow(context.Background())
	}

	if got := provider.getValidateCalled(); got != 1 {
		t.Errorf("the platform was contacted %d times for 10 file changes, want 1 — a file "+
			"changing in a loop must not become a request stream", got)
	}
}

// The floor is about how often this MACHINE talks to the platform, not about how often a
// particular trigger fires. A periodic validation that finished a second ago has already
// spent that budget, so a file change arriving behind it must wait its turn.
func TestValidator_PeriodicRunStampsTheFloor(t *testing.T) {
	v, provider := rateFloorValidator(t, time.Hour)

	v.runValidation(context.Background()) // the periodic loop's entry point
	v.RevalidateNow(context.Background())

	if got := provider.getValidateCalled(); got != 1 {
		t.Errorf("validate calls = %d, want 1 — the file-triggered run ignored a validation "+
			"that had just happened", got)
	}
}

// A zero floor means no floor, which is a legitimate configuration for tests and for an
// operator who knows what they are doing. Validate() clamps it in production.
func TestValidator_ZeroFloorDisablesThrottling(t *testing.T) {
	v, provider := rateFloorValidator(t, 0)

	v.RevalidateNow(context.Background())
	v.RevalidateNow(context.Background())

	if got := provider.getValidateCalled(); got != 2 {
		t.Errorf("validate calls = %d with throttling disabled, want 2", got)
	}
}

// performValidation now has two callers on two goroutines — the periodic loop and the
// watcher's worker — and both write storage and reload the manager. Without the mutex that
// is a race on the license file itself.
func TestValidator_ConcurrentValidationsAreSerialized(t *testing.T) {
	v, _ := rateFloorValidator(t, 0)

	done := make(chan struct{})
	for range 4 {
		go func() {
			defer func() { done <- struct{}{} }()
			for range 5 {
				v.runValidation(context.Background())
				v.RevalidateNow(context.Background())
			}
		}()
	}
	for range 4 {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("validations deadlocked")
		}
	}
}
