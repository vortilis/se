// request.go — idempotent remote CreatePortForward.
//
// A browser resends a POST on a new connection when the reused one died before
// the response arrived, so one Forward click could leave a second session
// waiting for a helper that never comes — holding an owner seat for the whole
// pending-attach timeout. The web client marks each attempt with request_id; a
// repeat of that attempt returns the session it already created, with a fresh
// capability, while the session still waits for its helper.
//
// Attempts sharing (owner, key) are serialized in this process, so concurrent
// duplicates cannot both create; each still runs on its own request context. A
// repeat that reaches a restarted process creates a new session, as before.
package remoteportforward

import (
	"context"
	"fmt"
	"sync"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// maxRequestIDLen bounds the client key; a UUID is 36.
const maxRequestIDLen = 64

// requestIdentity returns the attempt's key and fingerprint, zero when the
// client sent no key.
func requestIdentity(req *pbv1.PortForwardRequest) (remotepf.Request, error) {
	key := req.GetRequestId()
	if key == "" {
		return remotepf.Request{}, nil
	}
	if !validRequestID(key) {
		return remotepf.Request{}, status.Errorf(codes.InvalidArgument,
			"request_id must be 1-%d characters of A-Z, a-z, 0-9 and '-'", maxRequestIDLen)
	}
	return remotepf.Request{Key: key, Fingerprint: requestFingerprint(req)}, nil
}

func validRequestID(key string) bool {
	if len(key) == 0 || len(key) > maxRequestIDLen {
		return false
	}
	for _, r := range key {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-':
		default:
			return false
		}
	}
	return true
}

// requestFingerprint is everything that decides what the session forwards; a
// key replayed with any of it changed is a different request.
func requestFingerprint(req *pbv1.PortForwardRequest) string {
	target := "pod:" + req.GetPodName()
	if service := req.GetService(); service != nil {
		target = fmt.Sprintf("service:%s:%d", service.GetServiceName(), service.GetStrategy())
	}
	return fmt.Sprintf("%s\x00%s\x00%s\x00%d\x00%d\x00%d\x00%d",
		req.GetClusterName(), req.GetNamespace(), target, req.GetPort(), req.GetLocalPort(),
		req.GetForceMode(), req.GetProtocol())
}

// repeated answers a repeat of an attempt whose session still waits for its
// helper. found=false sends the caller down the normal creation path. The
// session's own lease and seat are reused; only the capability is new, and
// only one helper can ever claim the session (remotepf.Manager.Claim).
func (s *Service) repeated(
	ctx context.Context,
	req *pbv1.PortForwardRequest,
	owner string,
	request remotepf.Request,
) (response *pbv1.PortForwardResponse, found bool, err error) {
	pending, ok := s.manager.PendingByRequest(owner, request.Key)
	if !ok {
		return nil, false, nil
	}
	if pending.Fingerprint != request.Fingerprint {
		return nil, true, status.Error(codes.InvalidArgument, "request_id was already used for a different port-forward")
	}
	// The repeat answers for a cluster like a creation would.
	if err := s.targets.CheckAccess(ctx, req.GetClusterName()); err != nil {
		return nil, true, err
	}
	token, err := s.tokens.GeneratePortForwardToken(pending.Session.ID(), pending.Remaining)
	if err != nil {
		return nil, true, fmt.Errorf("failed to generate JWT token: %w", err)
	}
	s.logger.TypedWithFields(logpkg.LogTypeSession, map[string]any{
		"session_id": pending.Session.ID(), "cluster": req.GetClusterName(),
		"remaining_ms": pending.Remaining.Milliseconds(),
	}).Info("Repeated port-forward creation, returning the pending session")
	return s.response(req, pending.Session, token, pending.Remaining), true, nil
}

// requestLocks serializes the attempts that share one (owner, key). Entries
// live only while an attempt holds or waits for them. Zero value ready.
type requestLocks struct {
	mu    sync.Mutex
	locks map[string]*requestLock
}

type requestLock struct {
	sync.Mutex
	refs int
}

// lock blocks until no other attempt with the same owner and key runs. The
// holder is bounded by its own request context and the creation timeouts (and
// Envoy's route timeout); the waiter does not watch its context — the caller
// checks it once the lock is held. Waiters are the repeats of one click.
func (l *requestLocks) lock(owner, key string) (unlock func()) {
	id := owner + "\x00" + key
	l.mu.Lock()
	if l.locks == nil {
		l.locks = make(map[string]*requestLock)
	}
	entry := l.locks[id]
	if entry == nil {
		entry = &requestLock{}
		l.locks[id] = entry
	}
	entry.refs++
	l.mu.Unlock()

	entry.Lock()
	return func() {
		entry.Unlock()
		l.mu.Lock()
		entry.refs--
		if entry.refs == 0 {
			delete(l.locks, id)
		}
		l.mu.Unlock()
	}
}
