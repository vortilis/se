// access_cache_backoff.go paces the access credential watch's retries: the
// pause after a failed attempt doubles from the cache's retry delay up to a
// small ceiling, so a cluster whose credential expired (its agent is off,
// broken or gone) is re-read once per ceiling instead of once a second for
// ever, and a credential the agent writes again is still picked up within
// the ceiling. The pause starts over after the watch answers, or after a
// stream that lived at least the ceiling.
package registry

import (
	"context"
	"fmt"
	"math/rand/v2"
	"time"
)

// accessWatchJitter spreads the retries of many entries (±20%): after a
// gateway rollout every expired cluster on every replica fails at once.
const accessWatchJitter = 0.2

// WithAccessWatchRetryMaxDelay sets the ceiling of the growing pause between
// watch attempts. Zero keeps the pause fixed at the retry delay.
func WithAccessWatchRetryMaxDelay(ceiling time.Duration) AccessCredentialCacheOption {
	return func(c *AccessCredentialCache) error {
		if ceiling < 0 {
			return fmt.Errorf("access credential watch retry ceiling must not be negative")
		}
		c.maxRetryDelay = ceiling
		return nil
	}
}

// accessWatchBackoff is one watch's pause between attempts. Not shared: each
// entry's watch goroutine owns its own.
type accessWatchBackoff struct {
	base, ceiling, current time.Duration
}

func (c *AccessCredentialCache) newAccessWatchBackoff() accessWatchBackoff {
	return accessWatchBackoff{base: c.retryDelay, ceiling: max(c.maxRetryDelay, c.retryDelay)}
}

// next returns the pause before the next attempt: the base after a reset,
// then twice the previous one, never above the ceiling.
func (b *accessWatchBackoff) next() time.Duration {
	if b.current == 0 {
		b.current = b.base
	} else {
		b.current = min(2*b.current, b.ceiling)
	}
	return b.current
}

// reset starts the pause over: the watch answered, or a stream lived long.
func (b *accessWatchBackoff) reset() { b.current = 0 }

// livedLong reports whether a stream open since opened outlived the ceiling:
// its failure is not part of a run of quick failures.
func (b *accessWatchBackoff) livedLong(opened time.Time) bool {
	return time.Since(opened) >= b.ceiling
}

// jittered spreads delay by ±accessWatchJitter, never below a millisecond.
func jittered(delay time.Duration) time.Duration {
	spread := (rand.Float64()*2 - 1) * accessWatchJitter
	return max(time.Millisecond, time.Duration(float64(delay)*(1+spread)))
}

// waitAccessWatchRetry waits for the next attempt; false when ctx ended. The
// fixed pause (no ceiling) is not jittered, as before.
func (c *AccessCredentialCache) waitAccessWatchRetry(ctx context.Context, backoff *accessWatchBackoff) bool {
	delay := backoff.next()
	if backoff.ceiling > backoff.base {
		delay = jittered(delay)
	}
	if c.waitRetry != nil {
		return c.waitRetry(ctx, delay)
	}
	return waitAccessCredentialRetry(ctx, delay)
}
