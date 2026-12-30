// store.go is the read side of kubectl access, run by every kube-proxy
// replica and by the hub: informers over KubeAccessToken and KubeAccessGrant
// in the hub namespace, so a revocation reaches every replica within a watch
// event.
//
// A token or grant created a moment ago may not be in this replica's cache
// yet (kubectl right after the download). Such a miss is answered by one GET,
// shared by concurrent callers (singleflight) and bounded by a global rate:
// an id of the wrong shape, or a miss beyond the rate, is "unknown" without a
// read, so an unauthenticated caller cannot turn random tokens into API
// traffic.
//
// The kube-proxy also records each token's last use (status.lastUsedAt, the
// client address and User-Agent) at most once per interval, from a bounded
// queue: the token list shows it, the idle expiry counts it, and the hub's
// leader renews the trusted lease by it (leases.go). While a stream of the token
// is open it records that apart (status.streamSeenAt): it holds the user's seat
// and nothing else. It also deletes a token its holder revokes (setup.go).
package kubeaccess

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
	"golang.org/x/time/rate"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/tools/cache"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

const (
	userIndex = "user"
	// lastUsedQueueSize bounds pending last-use writes; a full queue drops the
	// write (the next request after the interval tries again).
	lastUsedQueueSize = 256
	// maxUserAgentLength bounds the stored User-Agent.
	maxUserAgentLength = 256
	lastUsedTimeout    = 5 * time.Second
)

// Listener is told about every change of a token or a grant, so the stream
// registry can re-check or close the streams that depend on it. Calls come
// from informer goroutines and must not block.
type Listener interface {
	TokenChanged(id, user string)
	GrantChanged(user string)
}

// StoreOptions parameterize a Store.
type StoreOptions struct {
	Namespace string
	// MissLookupQPS bounds cache-miss reads (config KubeAccess.MissLookupQPS).
	MissLookupQPS int
	// LastUsedInterval is the least time between two last-use writes of one
	// token; zero disables last-use writes (the hub never writes them).
	LastUsedInterval time.Duration
	Logger           *logpkg.Logger
}

// Store reads tokens and grants. Safe for concurrent use.
type Store struct {
	opts    StoreOptions
	tokens  dynamic.ResourceInterface
	grants  dynamic.ResourceInterface
	factory dynamicinformer.DynamicSharedInformerFactory

	tokenInformer cache.SharedIndexInformer
	grantInformer cache.SharedIndexInformer

	missLimiter *rate.Limiter
	missGroup   singleflight.Group

	listenersMu sync.RWMutex
	listeners   []Listener

	lastUsedMu      sync.Mutex
	lastUsedWritten map[string]time.Time
	lastUsedQueue   chan lastUsedWrite
}

type lastUsedWrite struct {
	id, ip, userAgent string
	at                time.Time
}

// NewStore builds the informers; Run starts them.
func NewStore(client dynamic.Interface, opts StoreOptions) (*Store, error) {
	if client == nil || opts.Namespace == "" || opts.MissLookupQPS <= 0 {
		return nil, fmt.Errorf("kube access store needs a client, a namespace and a miss lookup rate")
	}
	factory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(client, 0, opts.Namespace, nil)
	s := &Store{
		opts:            opts,
		tokens:          client.Resource(TokenGVR).Namespace(opts.Namespace),
		grants:          client.Resource(GrantGVR).Namespace(opts.Namespace),
		factory:         factory,
		tokenInformer:   factory.ForResource(TokenGVR).Informer(),
		grantInformer:   factory.ForResource(GrantGVR).Informer(),
		missLimiter:     rate.NewLimiter(rate.Limit(opts.MissLookupQPS), opts.MissLookupQPS),
		lastUsedWritten: make(map[string]time.Time),
		lastUsedQueue:   make(chan lastUsedWrite, lastUsedQueueSize),
	}
	if err := s.tokenInformer.AddIndexers(cache.Indexers{userIndex: userLabelIndex}); err != nil {
		return nil, fmt.Errorf("index tokens by user: %w", err)
	}
	if _, err := s.tokenInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj any) { s.notifyToken(obj, false) },
		UpdateFunc: func(_, obj any) { s.notifyToken(obj, false) },
		DeleteFunc: func(obj any) { s.notifyToken(obj, true) },
	}); err != nil {
		return nil, fmt.Errorf("watch tokens: %w", err)
	}
	if _, err := s.grantInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj any) { s.notifyGrant(obj) },
		UpdateFunc: func(_, obj any) { s.notifyGrant(obj) },
		DeleteFunc: func(obj any) { s.notifyGrant(obj) },
	}); err != nil {
		return nil, fmt.Errorf("watch grants: %w", err)
	}
	return s, nil
}

func userLabelIndex(obj any) ([]string, error) {
	object, ok := obj.(*unstructured.Unstructured)
	if !ok {
		return nil, nil
	}
	if key := object.GetLabels()[UserLabel]; key != "" {
		return []string{key}, nil
	}
	return nil, nil
}

// AddListener registers a listener; call before Run.
func (s *Store) AddListener(listener Listener) {
	s.listenersMu.Lock()
	defer s.listenersMu.Unlock()
	s.listeners = append(s.listeners, listener)
}

// Run starts the informers and the last-use writer until ctx ends.
func (s *Store) Run(ctx context.Context) {
	s.factory.Start(ctx.Done())
	if s.opts.LastUsedInterval > 0 {
		go s.writeLastUsed(ctx)
	}
	<-ctx.Done()
	s.factory.Shutdown()
}

// HasSynced reports whether both caches hold a full list. The kube-proxy is
// not ready before: a revoked token might still be in a stale cache.
func (s *Store) HasSynced() bool {
	return s.tokenInformer.HasSynced() && s.grantInformer.HasSynced()
}

// cachedGrant is user's grant from the cache alone, nil when absent.
func (s *Store) cachedGrant(user string) *Grant {
	obj, exists, err := s.grantInformer.GetIndexer().GetByKey(s.opts.Namespace + "/" + GrantName(user))
	if err != nil || !exists {
		return nil
	}
	return grantOf(obj.(*unstructured.Unstructured), user)
}

// Token returns token id from the cache, or — on a miss — from one bounded
// GET. found is false for an unknown id, an id of the wrong shape, a miss
// beyond the lookup rate, or an object that does not convert.
func (s *Store) Token(ctx context.Context, id string) (token Token, found bool, err error) {
	if !ValidID(id) {
		return Token{}, false, nil
	}
	if obj, exists, cacheErr := s.tokenInformer.GetIndexer().GetByKey(s.opts.Namespace + "/" + TokenName(id)); cacheErr == nil && exists {
		token, convErr := tokenFromObject(obj.(*unstructured.Unstructured))
		return token, convErr == nil, nil
	}
	obj, err := s.missLookup(ctx, "t/"+id, s.tokens, TokenName(id))
	if err != nil || obj == nil {
		return Token{}, false, err
	}
	token, convErr := tokenFromObject(obj)
	return token, convErr == nil, nil
}

// DeleteToken deletes token id: the one write of a token's spec outside the
// hub, for a token revoked by its holder (setup.go). The informers carry the
// deletion to every replica like the hub's own revocations; ErrTokenNotFound
// when it is gone already.
func (s *Store) DeleteToken(ctx context.Context, id string) error {
	if !ValidID(id) {
		return ErrTokenNotFound
	}
	if err := s.tokens.Delete(ctx, TokenName(id), metav1.DeleteOptions{}); err != nil {
		if apierrors.IsNotFound(err) {
			return ErrTokenNotFound
		}
		return fmt.Errorf("delete kubectl token: %w", err)
	}
	return nil
}

// Grant returns user's grant from the cache or one bounded GET; nil when the
// user has none.
func (s *Store) Grant(ctx context.Context, user string) (*Grant, error) {
	name := GrantName(user)
	if obj, exists, cacheErr := s.grantInformer.GetIndexer().GetByKey(s.opts.Namespace + "/" + name); cacheErr == nil && exists {
		return grantOf(obj.(*unstructured.Unstructured), user), nil
	}
	obj, err := s.missLookup(ctx, "g/"+name, s.grants, name)
	if err != nil || obj == nil {
		return nil, err
	}
	return grantOf(obj, user), nil
}

func grantOf(obj *unstructured.Unstructured, user string) *Grant {
	grant, err := grantFromObject(obj)
	if err != nil || grant.User != user {
		return nil
	}
	return &grant
}

// missLookupTimeout bounds one such read.
const missLookupTimeout = 10 * time.Second

// missLookup is the shared, rate-bounded GET of an object the cache misses.
// (nil, nil) is "not found" — absent, or refused by the rate.
func (s *Store) missLookup(ctx context.Context, key string, resource dynamic.ResourceInterface, name string) (*unstructured.Unstructured, error) {
	if !s.missLimiter.Allow() {
		return nil, nil
	}
	result, err, _ := s.missGroup.Do(key, func() (any, error) {
		// Detached from the first caller: its cancellation must not fail the
		// others that joined the read.
		readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), missLookupTimeout)
		defer cancel()
		obj, err := resource.Get(readCtx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return (*unstructured.Unstructured)(nil), nil
		}
		return obj, err
	})
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	return result.(*unstructured.Unstructured), nil
}

// TokensOf lists user's tokens from the cache.
func (s *Store) TokensOf(user string) []Token {
	objects, err := s.tokenInformer.GetIndexer().ByIndex(userIndex, UserKey(user))
	if err != nil {
		return nil
	}
	tokens := make([]Token, 0, len(objects))
	for _, obj := range objects {
		if token, err := tokenFromObject(obj.(*unstructured.Unstructured)); err == nil && token.User == user {
			tokens = append(tokens, token)
		}
	}
	return tokens
}

// AllTokens lists every token in the cache (the admin listing and GC).
func (s *Store) AllTokens() []Token {
	objects := s.tokenInformer.GetIndexer().List()
	tokens := make([]Token, 0, len(objects))
	for _, obj := range objects {
		if token, err := tokenFromObject(obj.(*unstructured.Unstructured)); err == nil {
			tokens = append(tokens, token)
		}
	}
	return tokens
}

// AllGrants lists every grant in the cache (GC).
func (s *Store) AllGrants() []Grant {
	objects := s.grantInformer.GetIndexer().List()
	grants := make([]Grant, 0, len(objects))
	for _, obj := range objects {
		if grant, err := grantFromObject(obj.(*unstructured.Unstructured)); err == nil {
			grants = append(grants, grant)
		}
	}
	return grants
}

// UserLastUsed is the latest last use of any of user's tokens.
func (s *Store) UserLastUsed(user string) time.Time {
	var latest time.Time
	for _, token := range s.TokensOf(user) {
		if token.LastUsedAt.After(latest) {
			latest = token.LastUsedAt
		}
	}
	return latest
}

// TouchLastUsed queues a last-use write for token when the stored one (or the
// last write this replica made) is older than the interval. Never blocks.
func (s *Store) TouchLastUsed(token Token, ip, userAgent string, now time.Time) {
	interval := s.opts.LastUsedInterval
	if interval <= 0 || now.Sub(token.LastUsedAt) < interval {
		return
	}
	s.lastUsedMu.Lock()
	if written, ok := s.lastUsedWritten[token.ID]; ok && now.Sub(written) < interval {
		s.lastUsedMu.Unlock()
		return
	}
	s.lastUsedWritten[token.ID] = now
	s.lastUsedMu.Unlock()
	if len(userAgent) > maxUserAgentLength {
		userAgent = userAgent[:maxUserAgentLength]
	}
	select {
	case s.lastUsedQueue <- lastUsedWrite{id: token.ID, ip: ip, userAgent: userAgent, at: now}:
	default:
		s.lastUsedMu.Lock()
		delete(s.lastUsedWritten, token.ID)
		s.lastUsedMu.Unlock()
	}
}

func (s *Store) writeLastUsed(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case write := <-s.lastUsedQueue:
			s.patchLastUsed(ctx, write)
		}
	}
}

func (s *Store) patchLastUsed(ctx context.Context, write lastUsedWrite) {
	patch, err := json.Marshal(map[string]any{"status": map[string]any{
		"lastUsedAt":        formatTime(write.at),
		"lastUsedIP":        write.ip,
		"lastUsedUserAgent": write.userAgent,
	}})
	if err != nil {
		return
	}
	callCtx, cancel := context.WithTimeout(ctx, lastUsedTimeout)
	defer cancel()
	if _, err := s.tokens.Patch(callCtx, TokenName(write.id), types.MergePatchType, patch, metav1.PatchOptions{}, "status"); err != nil {
		if !apierrors.IsNotFound(err) && s.opts.Logger != nil {
			s.opts.Logger.TypedWarnf(logpkg.LogTypeAuth, "kubectl access: recording last use of token %s failed: %v", write.id, err)
		}
		s.lastUsedMu.Lock()
		delete(s.lastUsedWritten, write.id)
		s.lastUsedMu.Unlock()
	}
}

// recordStream writes that a stream of token id is open at now, unless the token
// was used, or another replica wrote the same, within half the interval. A lost
// write is made up by the next one: the seat outlives several intervals.
func (s *Store) recordStream(ctx context.Context, id string, now time.Time, interval time.Duration) {
	obj, exists, err := s.tokenInformer.GetIndexer().GetByKey(s.opts.Namespace + "/" + TokenName(id))
	if err != nil || !exists || now.Sub(latestUse(obj.(*unstructured.Unstructured))) < interval/2 {
		return
	}
	patch, err := json.Marshal(map[string]any{"status": map[string]any{"streamSeenAt": formatTime(now)}})
	if err != nil {
		return
	}
	callCtx, cancel := context.WithTimeout(ctx, lastUsedTimeout)
	defer cancel()
	if _, err := s.tokens.Patch(callCtx, TokenName(id), types.MergePatchType, patch, metav1.PatchOptions{}, "status"); err != nil &&
		!apierrors.IsNotFound(err) && ctx.Err() == nil && s.opts.Logger != nil {
		s.opts.Logger.TypedWarnf(logpkg.LogTypeAuth, "kubectl access: recording an open stream of token %s failed: %v", id, err)
	}
}

// forgetToken drops this replica's last-use bookkeeping of a deleted token.
func (s *Store) forgetToken(id string) {
	s.lastUsedMu.Lock()
	delete(s.lastUsedWritten, id)
	s.lastUsedMu.Unlock()
}

// notifyToken tells the listeners about a token event; deleted is the
// informer's delete event (an object without finalizers carries no deletion
// timestamp there, so the timestamp cannot tell).
func (s *Store) notifyToken(obj any, deleted bool) {
	object := objectOf(obj)
	if object == nil {
		return
	}
	name := object.GetName()
	if len(name) <= len(tokenNamePrefix) {
		return
	}
	id := name[len(tokenNamePrefix):]
	user, _, _ := unstructured.NestedString(object.Object, "spec", "user")
	if deleted {
		s.forgetToken(id)
	}
	s.listenersMu.RLock()
	defer s.listenersMu.RUnlock()
	for _, listener := range s.listeners {
		listener.TokenChanged(id, user)
	}
}

func (s *Store) notifyGrant(obj any) {
	object := objectOf(obj)
	if object == nil {
		return
	}
	user, _, _ := unstructured.NestedString(object.Object, "spec", "user")
	if user == "" {
		return
	}
	s.listenersMu.RLock()
	defer s.listenersMu.RUnlock()
	for _, listener := range s.listeners {
		listener.GrantChanged(user)
	}
}

// objectOf unwraps an informer object, including a delete tombstone.
func objectOf(obj any) *unstructured.Unstructured {
	switch value := obj.(type) {
	case *unstructured.Unstructured:
		return value
	case cache.DeletedFinalStateUnknown:
		object, _ := value.Obj.(*unstructured.Unstructured)
		return object
	default:
		return nil
	}
}
