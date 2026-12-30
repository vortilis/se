// authority_report.go writes to scout-pf's log why it cannot reach the
// port-forward authority. The pod's readiness says only that the authority is
// stale; the reason (a certificate, a token, a Service) is known here alone.
package hub

import (
	"sync"
	"time"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// authorityReportEvery is how often the same reason is written again.
const authorityReportEvery = time.Minute

// authorityReport writes one line when a call starts to fail or fails for
// another reason, one a minute while it goes on, and one when it works again.
type authorityReport struct {
	what string
	log  *logpkg.Logger
	now  func() time.Time

	mu     sync.Mutex
	reason string
	at     time.Time
}

func newAuthorityReport(what string, log *logpkg.Logger) *authorityReport {
	return &authorityReport{what: what, log: log, now: time.Now}
}

// observe takes the outcome of one call; nil is a success.
func (r *authorityReport) observe(err error) {
	failed, recovered := r.due(err)
	switch {
	case r.log == nil:
	case failed:
		r.log.TypedWarnf(logpkg.LogTypeSession, "port-forward authority: %s fails: %v", r.what, err)
	case recovered:
		r.log.TypedInfof(logpkg.LogTypeSession, "port-forward authority: %s works again", r.what)
	}
}

func (r *authorityReport) due(err error) (failed, recovered bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil {
		recovered = r.reason != ""
		r.reason = ""
		return false, recovered
	}
	now := r.now()
	if err.Error() == r.reason && now.Sub(r.at) < authorityReportEvery {
		return false, false
	}
	r.reason, r.at = err.Error(), now
	return true, false
}
