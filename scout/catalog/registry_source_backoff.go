// registry_source_backoff.go is the reconnect backoff of the registry source:
// exponential from Min, capped at Max, with downward jitter, reset after every
// published snapshot.
//
// The jitter only shortens a delay (delay ∈ (base·(1−Jitter), base]), so Max is
// a hard ceiling and Min·(1−Jitter) > 0 is a hard floor: a gateway that fails
// every open can never drive the source into a hot loop. All three values come
// from configuration (RegistrySourceOptions); nothing here is hardcoded.
package catalog

import "time"

// reconnectBackoff is owned by one Run goroutine; not safe for concurrent use.
type reconnectBackoff struct {
	min, max time.Duration
	jitter   float64        // fraction in [0, 1)
	random   func() float64 // uniform in [0, 1)
	base     time.Duration  // un-jittered delay of the next attempt; 0 = min
}

func newReconnectBackoff(min, max time.Duration, jitter float64, random func() float64) *reconnectBackoff {
	return &reconnectBackoff{min: min, max: max, jitter: jitter, random: random}
}

// next returns the delay before the next reopen and doubles the base for the
// attempt after it (up to max).
func (b *reconnectBackoff) next() time.Duration {
	base := b.base
	if base <= 0 {
		base = b.min
	}
	if base > b.max {
		base = b.max
	}
	if base > b.max/2 {
		b.base = b.max
	} else {
		b.base = base * 2
	}
	delay := base - time.Duration(float64(base)*b.jitter*b.random())
	if delay <= 0 {
		// Only reachable through float rounding on a nanosecond-scale base;
		// never let it become a zero-delay reopen.
		delay = base
	}
	return delay
}

// reset makes the next delay min again. Called after a snapshot is published:
// the gateway proved healthy, so the next failure is a fresh incident.
func (b *reconnectBackoff) reset() { b.base = 0 }
