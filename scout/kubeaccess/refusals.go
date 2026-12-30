// refusals.go makes the kube-proxy's refusals diagnosable.
// The client gets the answer (status.go); the log gets who was refused, for
// what and, for a lease, since when — the request log alone has none of it,
// because the user and the cluster are known only once a request is admitted.
//
// One client keeps asking after a refusal (a desktop app polls every cluster
// once a minute), so the log takes the first refusal of one token for one
// reason and then at most one line per DiagnosticLogInterval, saying how many
// it left out. A request without a usable token is keyed by the client's
// address instead, so random tokens cannot grow the throttle. Every refusal is
// counted in scout_kubectl_refusals_total.
package kubeaccess

import (
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// Refusal reasons: the label of scout_kubectl_refusals_total and of the log.
const (
	// RefusedNoToken: no usable VorPilot token — none, more than one, not a
	// vpt_ token, or one in the query.
	RefusedNoToken         = "no_token"
	RefusedBadPath         = "bad_path"
	RefusedUnknownToken    = "unknown_token"
	RefusedReservedUser    = "reserved_user"
	RefusedBlocked         = "blocked"    // an administrator blocked the user
	RefusedSeatFreed       = "seat_freed" // an administrator freed the user's seat a moment ago
	RefusedExpired         = "expired"
	RefusedIdle            = "idle"
	RefusedLeaseExpired    = "lease_expired"
	RefusedDisabled        = "disabled" // the user's UserGroups object turned kubectl off
	RefusedImpersonation   = "impersonation"
	RefusedNoLicense       = "no_license"
	RefusedNotVisible      = "not_visible"
	RefusedPolicyNotLoaded = "policy_not_loaded"
	RefusedTooMany         = "too_many"
	RefusedAccessChanged   = "access_changed"
)

// Refusals counts the kube-proxy's refusals by reason; the kube-proxy process
// registers it.
var Refusals = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "scout_kubectl_refusals_total",
	Help: "kubectl requests the kube-proxy answered itself instead of proxying, by reason (bad or missing token, expiry, idle, lease to renew, turned off for the user, blocked user, freed seat, impersonation, license, visibility, policy not loaded, limits).",
}, []string{"reason"})

// throttleMaxKeys bounds the keys one LogThrottle keeps.
const throttleMaxKeys = 4096

// LogThrottle lets one log line per key through per interval and counts the
// ones it holds back. It keeps at most throttleMaxKeys keys: when full it
// forgets those whose interval has passed, then arbitrary ones — the worst
// case is an extra line, never unbounded memory. Safe for concurrent use; a
// nil throttle lets every line through.
type LogThrottle struct {
	mu       sync.Mutex
	interval time.Duration
	entries  map[string]*throttleEntry
}

type throttleEntry struct {
	last time.Time
	held int
}

// NewLogThrottle returns a throttle of interval.
func NewLogThrottle(interval time.Duration) *LogThrottle {
	return &LogThrottle{interval: interval, entries: map[string]*throttleEntry{}}
}

// Allow reports whether a line for key may be written at now, and how many
// lines for key were held back since the last one written.
func (t *LogThrottle) Allow(key string, now time.Time) (bool, int) {
	if t == nil {
		return true, 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if entry, ok := t.entries[key]; ok {
		if now.Sub(entry.last) < t.interval {
			entry.held++
			return false, 0
		}
		held := entry.held
		entry.last, entry.held = now, 0
		return true, held
	}
	if len(t.entries) >= throttleMaxKeys {
		t.prune(now)
	}
	t.entries[key] = &throttleEntry{last: now}
	return true, 0
}

// prune forgets the keys whose interval has passed and, if that frees too
// little, an eighth of the rest. Callers hold mu.
func (t *LogThrottle) prune(now time.Time) {
	for key, entry := range t.entries {
		if now.Sub(entry.last) >= t.interval {
			delete(t.entries, key)
		}
	}
	excess := len(t.entries) - throttleMaxKeys + throttleMaxKeys/8
	for key := range t.entries {
		if excess <= 0 {
			break
		}
		delete(t.entries, key)
		excess--
	}
}

// noteRefusal counts refused and logs it through the throttle.
func (p *Proxy) noteRefusal(r *http.Request, refused refusal, clusterID string) {
	Refusals.WithLabelValues(refused.reason).Inc()
	if p.opts.Logger == nil {
		return
	}
	key := "client " + p.clientIP(r) + " " + refused.reason
	if refused.tokenID != "" {
		key = "token " + refused.tokenID + " " + refused.reason
	}
	ok, held := p.refusalLog.Allow(key, p.now())
	if !ok {
		return
	}
	fields := map[string]any{
		"reason": refused.reason, "user": refused.user, "token": refused.tokenID,
		"cluster": clusterID, "client": p.clientIP(r), "method": r.Method, "path": r.URL.Path,
		"status": refused.code,
	}
	if !refused.leaseEnd.IsZero() {
		fields["lease_end"] = refused.leaseEnd.UTC().Format(time.RFC3339)
	}
	if held > 0 {
		fields["held_back"] = held
	}
	// The query is never logged: it carries exec commands.
	p.opts.Logger.TypedWithFields(logpkg.LogTypeAuth, fields).Warn("kubectl refused")
}
