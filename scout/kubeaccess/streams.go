// streams.go is the kube-proxy's registry of in-flight requests and its
// limits. Access is checked when a request starts, but kubectl keeps many open
// for as long as the user likes (exec -it, attach, port-forward, logs -f,
// get -w): without the registry a revoked token, a reset lease, a cluster
// switched to "off" or hidden, or a lost license would leave every open stream
// running. Each request registers with its own cancel (for an upgrade,
// cancelling the request context makes net/http/httputil close the hijacked
// connection) and is re-checked:
//
//   - when the store reports a change of its token or of its user's grant;
//   - when the policy (visibility and kubectl section) or the license changes;
//   - at its deadline — the first instant its lease, idle or absolute expiry
//     would refuse it — rescheduled on every re-check, so a renewal keeps a
//     long stream alive past the old deadline.
//
// An open stream makes no new request, so the token's last use says nothing of
// it: RecordStreams writes that it is open every last-use interval, and the hub
// keeps the user's seat by it (leases.go). It renews no lease and does not move
// the idle expiry: the stream ends with the lease as before.
//
// Limits are per replica (the docs say so): concurrent requests per user,
// long-lived streams per user, and long-lived streams of the replica.
package kubeaccess

import (
	"context"
	"errors"
	"sync"
	"time"
)

// errLimit is answered 429.
var errLimit = errors.New("too many concurrent kubectl requests")

// streamCheck re-decides a registered request: whether it may continue, and
// until when. It runs outside the registry lock and must not block on I/O
// beyond the store's bounded cache-miss read.
type streamCheck func(stream streamInfo) (allowed bool, deadline time.Time)

// streamInfo is what a re-check needs to know about a request. GroupsHash is
// the grant's snapshot the request was impersonated with: an open stream
// keeps its headers, so a new snapshot closes it (kubectl reconnects with the
// new groups).
type streamInfo struct {
	TokenID    string
	User       string
	ClusterID  string
	GroupsHash string
}

type registeredStream struct {
	info   streamInfo
	long   bool
	cancel context.CancelFunc
	timer  *time.Timer
}

// RegistryLimits bound concurrent requests on one replica.
type RegistryLimits struct {
	RequestsPerUser int
	StreamsPerUser  int
	Streams         int
}

type streamRegistry struct {
	check  streamCheck
	limits RegistryLimits
	now    func() time.Time

	mu           sync.Mutex
	seq          uint64
	streams      map[uint64]*registeredStream
	userRequests map[string]int
	userStreams  map[string]int
	longStreams  int
}

func newStreamRegistry(check streamCheck, limits RegistryLimits) *streamRegistry {
	return &streamRegistry{
		check:        check,
		limits:       limits,
		now:          time.Now,
		streams:      map[uint64]*registeredStream{},
		userRequests: map[string]int{},
		userStreams:  map[string]int{},
	}
}

// admit registers a request that was allowed until deadline. long marks a
// stream (watch, follow, upgrade). release must be called when the request
// ends; it is idempotent.
func (r *streamRegistry) admit(info streamInfo, long bool, deadline time.Time, cancel context.CancelFunc) (release func(), err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.userRequests[info.User] >= r.limits.RequestsPerUser {
		return nil, errLimit
	}
	if long && (r.userStreams[info.User] >= r.limits.StreamsPerUser || r.longStreams >= r.limits.Streams) {
		return nil, errLimit
	}
	r.seq++
	seq := r.seq
	stream := &registeredStream{info: info, long: long, cancel: cancel}
	r.streams[seq] = stream
	r.userRequests[info.User]++
	if long {
		r.userStreams[info.User]++
		r.longStreams++
	}
	r.scheduleLocked(seq, stream, deadline)
	var once sync.Once
	return func() { once.Do(func() { r.remove(seq) }) }, nil
}

func (r *streamRegistry) remove(seq uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	stream, ok := r.streams[seq]
	if !ok {
		return
	}
	delete(r.streams, seq)
	if stream.timer != nil {
		stream.timer.Stop()
	}
	if r.userRequests[stream.info.User]--; r.userRequests[stream.info.User] <= 0 {
		delete(r.userRequests, stream.info.User)
	}
	if stream.long {
		if r.userStreams[stream.info.User]--; r.userStreams[stream.info.User] <= 0 {
			delete(r.userStreams, stream.info.User)
		}
		r.longStreams--
	}
}

// openTokens lists the tokens with a long-lived stream open.
func (r *streamRegistry) openTokens() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	seen := map[string]bool{}
	var ids []string
	for _, stream := range r.streams {
		if stream.long && !seen[stream.info.TokenID] {
			seen[stream.info.TokenID] = true
			ids = append(ids, stream.info.TokenID)
		}
	}
	return ids
}

// RecordStreams writes the tokens with a stream open here every interval until
// ctx ends; zero records nothing.
func (p *Proxy) RecordStreams(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for _, id := range p.registry.openTokens() {
				p.opts.Store.recordStream(ctx, id, p.now(), interval)
			}
		}
	}
}

// scheduleLocked (re)arms the deadline timer of a registered stream.
func (r *streamRegistry) scheduleLocked(seq uint64, stream *registeredStream, deadline time.Time) {
	if stream.timer != nil {
		stream.timer.Stop()
		stream.timer = nil
	}
	if deadline.IsZero() {
		return
	}
	stream.timer = time.AfterFunc(deadline.Sub(r.now()), func() {
		r.recheck(func(candidate uint64, _ streamInfo) bool { return candidate == seq })
	})
}

// TokenChanged re-checks the requests made with token id (Listener).
func (r *streamRegistry) TokenChanged(id, _ string) {
	go r.recheck(func(_ uint64, info streamInfo) bool { return info.TokenID == id })
}

// GrantChanged re-checks user's requests (Listener).
func (r *streamRegistry) GrantChanged(user string) {
	go r.recheck(func(_ uint64, info streamInfo) bool { return info.User == user })
}

// recheckAll re-checks every request (policy or license change).
func (r *streamRegistry) recheckAll() {
	r.recheck(func(uint64, streamInfo) bool { return true })
}

// recheck re-decides the matching requests outside the lock, then cancels the
// refused ones and reschedules the rest.
func (r *streamRegistry) recheck(match func(seq uint64, info streamInfo) bool) {
	r.mu.Lock()
	candidates := make(map[uint64]streamInfo)
	for seq, stream := range r.streams {
		if match(seq, stream.info) {
			candidates[seq] = stream.info
		}
	}
	r.mu.Unlock()

	type decision struct {
		allowed  bool
		deadline time.Time
	}
	decisions := make(map[uint64]decision, len(candidates))
	for seq, info := range candidates {
		allowed, deadline := r.check(info)
		decisions[seq] = decision{allowed: allowed, deadline: deadline}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	for seq, verdict := range decisions {
		stream, ok := r.streams[seq]
		if !ok {
			continue
		}
		if !verdict.allowed {
			stream.cancel()
			if stream.timer != nil {
				stream.timer.Stop()
				stream.timer = nil
			}
			continue
		}
		r.scheduleLocked(seq, stream, verdict.deadline)
	}
}
