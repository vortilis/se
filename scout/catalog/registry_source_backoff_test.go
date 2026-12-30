// registry_source_backoff_test.go covers the reconnect backoff (doubling from
// Min, hard ceiling at Max, downward jitter with a positive floor, reset) and
// the registry source options validation.
package catalog

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReconnectBackoff_DoublesUpToCeilingAndResets(t *testing.T) {
	b := newReconnectBackoff(100*time.Millisecond, 700*time.Millisecond, 0, func() float64 { return 0 })
	var got []time.Duration
	for i := 0; i < 6; i++ {
		got = append(got, b.next())
	}
	assert.Equal(t, []time.Duration{
		100 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond,
		700 * time.Millisecond, 700 * time.Millisecond, 700 * time.Millisecond,
	}, got)
	b.reset()
	assert.Equal(t, 100*time.Millisecond, b.next())
	assert.Equal(t, 200*time.Millisecond, b.next())
}

func TestReconnectBackoff_JitterStaysWithinFloorAndCeiling(t *testing.T) {
	const jitter = 0.5
	for _, r := range []float64{0, 0.25, 0.5, 0.999999} {
		b := newReconnectBackoff(100*time.Millisecond, 400*time.Millisecond, jitter, func() float64 { return r })
		for i := 0; i < 8; i++ {
			base := 100 * time.Millisecond << i
			if base > 400*time.Millisecond {
				base = 400 * time.Millisecond
			}
			delay := b.next()
			assert.LessOrEqual(t, delay, 400*time.Millisecond, "ceiling is hard (r=%v, attempt %d)", r, i)
			assert.LessOrEqual(t, delay, base)
			assert.Greater(t, delay, time.Duration(float64(base)*(1-jitter))-time.Nanosecond,
				"jitter never shortens below base·(1−jitter) (r=%v, attempt %d)", r, i)
			assert.Positive(t, delay, "never a zero-delay reopen")
		}
	}
	// The shortening is proportional: r=0.5 with jitter 0.5 takes 25% off.
	b := newReconnectBackoff(time.Second, time.Second, jitter, func() float64 { return 0.5 })
	assert.Equal(t, 750*time.Millisecond, b.next())
}

func TestReconnectBackoff_NanosecondBaseNeverZero(t *testing.T) {
	b := newReconnectBackoff(time.Nanosecond, time.Nanosecond, 0.999, func() float64 { return 0.999 })
	assert.Equal(t, time.Nanosecond, b.next())
}

func TestRegistrySourceOptions_Validate(t *testing.T) {
	valid := RegistrySourceOptions{BackoffMin: time.Second, BackoffMax: time.Minute, BackoffJitter: 0.2, Logger: testLogger(t)}
	require.NoError(t, valid.Validate())
	equal := valid
	equal.BackoffMax = equal.BackoffMin
	require.NoError(t, equal.Validate(), "a constant backoff is allowed")

	cases := map[string]func(o *RegistrySourceOptions){
		"zero min":        func(o *RegistrySourceOptions) { o.BackoffMin = 0 },
		"negative min":    func(o *RegistrySourceOptions) { o.BackoffMin = -time.Second },
		"max below min":   func(o *RegistrySourceOptions) { o.BackoffMax = time.Millisecond },
		"negative jitter": func(o *RegistrySourceOptions) { o.BackoffJitter = -0.1 },
		"jitter of one":   func(o *RegistrySourceOptions) { o.BackoffJitter = 1 },
		"no logger":       func(o *RegistrySourceOptions) { o.Logger = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			o := valid
			mutate(&o)
			require.Error(t, o.Validate())
			_, err := NewRegistrySource(newFakeRegistry(), o)
			require.Error(t, err)
		})
	}
	_, err := NewRegistrySource(nil, valid)
	require.Error(t, err)
}
