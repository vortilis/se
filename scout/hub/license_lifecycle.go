// license_lifecycle.go runs the license's background work:
// the license file and Secret watchers, the validators
// of a process without leader election (with a LeaseManager they run as
// leader-only work registered at build time), the read-only observer and the
// expiry tick. The same Start serves the consumer roles (port-forward,
// kube-proxy): watchers, observer and tick only.
//
// The license is single-use: Start after Stop does nothing (l.run) — the
// watchers it started are not restarted. (Under leader election the validators
// run one epoch at a time through RunEpoch instead.)
package hub

import (
	"context"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/licensing"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// defaultExpiryTickInterval is the safety-net cadence applied when the settings
// carry a zero/negative ExpiryTickInterval (typically a hand-built
// licensingconfig.Config that never went through Validate). Mirrors
// licensingconfig.Default().ExpiryTickInterval.
const defaultExpiryTickInterval = 1 * time.Minute

// licenseRun is the lifecycle state of a licensingLicense.
type licenseRun int

const (
	licenseIdle licenseRun = iota
	licenseRunning
	licenseStopped
)

// Start runs the background work until ctx ends or Stop. A second Start, or a
// Start after Stop, does nothing.
func (l *licensingLicense) Start(ctx context.Context) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.run != licenseIdle {
		return
	}
	l.run = licenseRunning
	runCtx, cancel := context.WithCancel(ctx)
	l.cancel = cancel
	// The tick needs no watcher: a license that ends by time changes no
	// Secret, and without it the hub would keep the license's seats for good.
	l.tickDone = startExpiryStateTick(runCtx, l.deps.resolver, l.settings.ExpiryTickInterval, l.log)
	l.startWork(runCtx)
}

// startWork starts the watchers and validators and records how to stop them.
// Stop runs the records in reverse: validators and the observer before the
// watchers whose files they write.
func (l *licensingLicense) startWork(ctx context.Context) {
	if l.deps.watcher == nil {
		return
	}
	go func() {
		if err := l.deps.watcher.Start(ctx); err != nil {
			l.log.TypedWarnf(logpkg.LogTypeLicensing, "LicenseWatcher exited: %v", err)
		}
	}()
	l.stops = append(l.stops, licenseStop{"LicenseWatcher", l.deps.watcher.Stop})
	l.log.TypedInfo(logpkg.LogTypeLicensing, "LicenseWatcher started")
	if l.deps.secretWatcher != nil {
		go l.deps.secretWatcher.Start(ctx)
		l.stops = append(l.stops, licenseStop{"SecretWatcher", l.deps.secretWatcher.Stop})
		l.log.TypedInfo(logpkg.LogTypeLicensing, "SecretWatcher started (K8s Secret watch)")
	}
	// The role or replica that writes no license asks the platform itself.
	if l.deps.observer != nil {
		go l.deps.observer.Start(ctx)
		l.stops = append(l.stops, licenseStop{"license observer", l.deps.observer.Stop})
		l.log.TypedInfo(logpkg.LogTypeLicensing, "license observer started (read-only online check)")
	}
	if l.directLifecycle() && l.deps.validator != nil {
		go l.deps.validator.Start(ctx)
		l.stops = append(l.stops, licenseStop{"LicenseValidator", l.deps.validator.Stop})
		l.log.TypedInfo(logpkg.LogTypeLicensing, "LicenseValidator started (direct, no leader election)")
	}
}

// directLifecycle: without leader election and outside a consumer role the
// validators run here instead of as leader-only work.
func (l *licensingLicense) directLifecycle() bool {
	return l.leases == nil && l.cfg.IsMainRole()
}

// licenseStop is one started component and how to stop (and wait for) it.
type licenseStop struct {
	name string
	stop func()
}

// Stop cancels the background work and waits for everything Start ran: the
// tick, the validators, the observer and the watchers. Idempotent; before
// Start it only makes a later Start do nothing.
func (l *licensingLicense) Stop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	running := l.run == licenseRunning
	l.run = licenseStopped
	if !running {
		return
	}
	l.cancel()
	for i := len(l.stops) - 1; i >= 0; i-- {
		l.stops[i].stop()
		l.log.TypedInfo(logpkg.LogTypeLicensing, l.stops[i].name+" stopped")
	}
	l.stops = nil
	<-l.tickDone
}

// startExpiryStateTick recomputes the license's state on a tick, so a license
// that ends by time (its term, the days without contact) is noticed without a
// Secret change; the resolver's state-change callbacks fire on the transition.
// It ticks whatever the state is: a license that could not be checked at start
// is not in force, and the tick is what checks it again. The returned channel
// closes when the tick has stopped.
func startExpiryStateTick(ctx context.Context, resolver *licensing.Resolver, interval time.Duration, log *logpkg.Logger) <-chan struct{} {
	done := make(chan struct{})
	if resolver == nil {
		close(done)
		return done
	}
	if interval <= 0 {
		interval = defaultExpiryTickInterval
	}
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if license := resolver.Manager(); license != nil {
					license.RecomputeState()
				}
			}
		}
	}()
	log.TypedInfof(logpkg.LogTypeLicensing, "ExpiryStateTick started (interval=%s)", interval)
	return done
}
