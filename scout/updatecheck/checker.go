// checker.go is the leader's loop. It asks once a day, and an hour after a
// request that was not answered. The time is written before the request goes
// out: a hub that cannot write does not ask, and one that restarts over and
// over does not ask over and over. A failure is only logged: the UI says
// nothing about it, and the hub works the same without an answer.
package updatecheck

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync/atomic"
	"time"

	"k8s.io/client-go/kubernetes"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

const (
	checkInterval = 24 * time.Hour
	// retryInterval: after a request without an answer, and between two looks at
	// a license that keeps the hub from asking.
	retryInterval = time.Hour
	// storeRetryInterval: after the Secret could not be read or written.
	storeRetryInterval = 5 * time.Minute
	// startDelay is how long a new leader waits before it asks: whoever installs
	// a hub may be about to enter an air-gapped license or to turn the check off.
	startDelay = 5 * time.Minute

	maxClockDifference = 10 * time.Minute
)

// License is what the check asks about the hub's license.
type License struct {
	// InForce: the hub has a license key that gives it its seats.
	InForce bool
	// NoRequests: the hub holds an air-gapped license, or one it cannot read,
	// which may be one. Such a hub sends nothing.
	NoRequests bool
}

// Checker asks and keeps the answer.
type Checker struct {
	store   *store
	ask     func(ctx context.Context, hasKey bool) (Answer, error)
	license func() License
	version string // the hub's own
	log     *logpkg.Logger
	now     func() time.Time

	answer  atomic.Pointer[Answer] // the last one read or given; nil before
	failure string                 // the cause of the last failure logged; Run's goroutine only
}

// New returns a Checker over the Secret in namespace. version is the hub's own,
// license is asked before every request and every time the lines are read.
func New(clientset kubernetes.Interface, namespace, version string, client *Client, license func() License, log *logpkg.Logger) *Checker {
	return &Checker{
		store: newStore(clientset, namespace), ask: client.Ask, license: license,
		version: version, log: log, now: time.Now,
	}
}

// Lines are the announcements to show now, the first one first. They are known
// on the leader only.
func (c *Checker) Lines() []Announcement {
	answer := c.answer.Load()
	if answer == nil || c.license().NoRequests {
		return nil
	}
	return answer.lines(c.version, c.now())
}

// Run asks until ctx ends. Run it with RunWhenLeader.
func (c *Checker) Run(ctx context.Context) {
	notBefore := c.now().Add(startDelay)
	for {
		timer := time.NewTimer(c.step(ctx, notBefore))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// step reads the Secret, asks if it is time and returns how long to wait for
// the next step.
func (c *Checker) step(ctx context.Context, notBefore time.Time) time.Duration {
	secret, st, err := c.store.load(ctx)
	if err != nil {
		c.failed(ctx, "Secret", err)
		return storeRetryInterval
	}
	c.publish(st)
	if wait := max(st.wait(c.now()), notBefore.Sub(c.now())); wait > 0 {
		return wait
	}
	license := c.license()
	if license.NoRequests {
		return retryInterval
	}
	st.AskedAt, st.Answered = c.now().UTC(), false
	if secret, err = c.store.save(ctx, secret, st); err != nil {
		c.failed(ctx, "Secret", err)
		return storeRetryInterval
	}
	answer, err := c.ask(ctx, license.InForce)
	if err != nil {
		c.failed(ctx, "request", err)
		return retryInterval
	}
	c.answer.Store(&answer)
	if st.Answer, err = json.Marshal(answer); err == nil {
		st.Answered = true
		_, err = c.store.save(ctx, secret, st)
	}
	if err != nil {
		c.failed(ctx, "Secret", err)
		return retryInterval
	}
	c.failure = ""
	c.log.TypedInfof(logpkg.LogTypeSystem, "update check: the newest release is %q, %d announcement(s)", answer.Latest, len(answer.Announcements))
	return st.wait(c.now())
}

// wait is how long after now the next request is due; not positive: now. A time
// further ahead than two nodes' clocks may differ is a clock that was wrong
// then, and would keep the hub from asking until it comes.
func (st state) wait(now time.Time) time.Duration {
	if st.AskedAt.Sub(now) > maxClockDifference {
		return 0
	}
	interval := retryInterval
	if st.Answered {
		interval = checkInterval
	}
	return st.AskedAt.Add(interval).Sub(now)
}

// publish takes the stored answer, checked again: the Secret may have been
// edited, or written by a version with other rules.
func (c *Checker) publish(st state) {
	if len(st.Answer) == 0 {
		return
	}
	if answer, err := parseAnswer(st.Answer); err == nil {
		c.answer.Store(&answer)
	}
}

// failed logs a failure of what once, and again only when that or its cause
// changes: a hub without a way out would repeat it every hour. The cause is the
// innermost error; the ones around it, and a DNS error itself, name the
// connection's port, a new one each time. Losing leadership is no failure.
func (c *Checker) failed(ctx context.Context, what string, err error) {
	if ctx.Err() != nil {
		return
	}
	cause := err
	for inner := errors.Unwrap(cause); inner != nil; inner = errors.Unwrap(cause) {
		cause = inner
	}
	failure := what + ": " + cause.Error()
	if dns, ok := errors.AsType[*net.DNSError](err); ok {
		failure = what + ": lookup " + dns.Name
	}
	if failure != c.failure {
		c.failure = failure
		c.log.TypedInfof(logpkg.LogTypeSystem, "update check: %v; trying again later (%s=false turns the check off)", err, EnvEnabled)
	}
}
