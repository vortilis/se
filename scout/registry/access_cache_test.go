// access_cache_test.go verifies bounded credential watches, exact-version
// invalidation, fail-closed transitions, and serial refresh coalescing.
package registry

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

type accessCacheStreamResult struct {
	response *controlv1.WatchAccessCredentialResponse
	err      error
}

type accessCacheFakeStream struct {
	ctx     context.Context
	results chan accessCacheStreamResult
}

func newAccessCacheFakeStream() *accessCacheFakeStream {
	return &accessCacheFakeStream{results: make(chan accessCacheStreamResult, 8)}
}

func (s *accessCacheFakeStream) Recv() (*controlv1.WatchAccessCredentialResponse, error) {
	select {
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	case result := <-s.results:
		return result.response, result.err
	}
}

func (s *accessCacheFakeStream) send(response *controlv1.WatchAccessCredentialResponse) {
	s.results <- accessCacheStreamResult{response: response}
}

func (s *accessCacheFakeStream) fail(err error) {
	s.results <- accessCacheStreamResult{err: err}
}

type accessCacheFakeSource struct {
	mu            sync.Mutex
	getResponse   *controlv1.GetAccessCredentialResponse
	getErr        error
	getCalls      int
	watchCalls    int
	streams       chan *accessCacheFakeStream
	watchRequests chan *controlv1.WatchAccessCredentialRequest
}

func newAccessCacheFakeSource(credential *controlv1.AgentAccessCredential) *accessCacheFakeSource {
	return &accessCacheFakeSource{
		getResponse:   &controlv1.GetAccessCredentialResponse{Credential: credential},
		streams:       make(chan *accessCacheFakeStream, 8),
		watchRequests: make(chan *controlv1.WatchAccessCredentialRequest, 8),
	}
}

func (s *accessCacheFakeSource) GetAccessCredential(context.Context, string) (*controlv1.GetAccessCredentialResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.getCalls++
	if s.getErr != nil {
		return nil, s.getErr
	}
	return proto.Clone(s.getResponse).(*controlv1.GetAccessCredentialResponse), nil
}

func (s *accessCacheFakeSource) WatchAccessCredential(ctx context.Context, request *controlv1.WatchAccessCredentialRequest) (AccessCredentialStream, error) {
	stream := <-s.streams
	stream.ctx = ctx
	s.mu.Lock()
	s.watchCalls++
	s.mu.Unlock()
	s.watchRequests <- proto.Clone(request).(*controlv1.WatchAccessCredentialRequest)
	return stream, nil
}

func (s *accessCacheFakeSource) calls() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getCalls, s.watchCalls
}

func TestAccessCredentialCache_ConcurrentResolveSharesWatchAndReturnsClone(t *testing.T) {
	credential := accessCacheCredential("rc-shared", 1, time.Now().Add(time.Hour))
	source := newAccessCacheFakeSource(credential)
	stream := newAccessCacheFakeStream()
	source.streams <- stream
	cache := newTestAccessCache(t, source, 4, nil)

	const callers = 12
	results := make(chan CachedAccessCredential, callers)
	errs := make(chan error, callers)
	for range callers {
		go func() {
			result, err := cache.Resolve(context.Background(), "rc-shared")
			results <- result
			errs <- err
		}()
	}
	request := receiveWatchRequest(t, source.watchRequests)
	if request.GetAfterResourceVersion() != "" || request.GetAfterRegistrationUid() != "" {
		t.Fatalf("initial request cursor = %#v", request)
	}
	stream.send(accessCacheUpsert("uid-a", "10", credential))

	for range callers {
		result := <-results
		if err := <-errs; err != nil {
			t.Fatalf("Resolve failed: %v", err)
		}
		if result.Version() != (AccessCredentialVersion{RegistrationUID: "uid-a", AccessRevision: 1, IdentityRevision: 7, LifecycleGeneration: 9}) {
			t.Fatalf("unexpected version: %#v", result.Version())
		}
	}
	getCalls, watchCalls := source.calls()
	if getCalls != 1 || watchCalls != 1 {
		t.Fatalf("calls get/watch = %d/%d, want 1/1", getCalls, watchCalls)
	}

	first, err := cache.Resolve(context.Background(), "rc-shared")
	if err != nil {
		t.Fatal(err)
	}
	first.Credential.BearerToken = "mutated-by-caller"
	second, err := cache.Resolve(context.Background(), "rc-shared")
	if err != nil {
		t.Fatal(err)
	}
	if second.Credential.GetBearerToken() != "token-1" {
		t.Fatalf("cache-owned token was mutated: %q", second.Credential.GetBearerToken())
	}
}

func TestAccessCredentialCache_RotationPrivateRVAndTombstoneInvalidation(t *testing.T) {
	firstCredential := accessCacheCredential("rc-rotate", 1, time.Now().Add(time.Hour))
	source := newAccessCacheFakeSource(firstCredential)
	stream := newAccessCacheFakeStream()
	source.streams <- stream
	invalidations := make(chan AccessCredentialInvalidation, 4)
	cache := newTestAccessCache(t, source, 4, func(event AccessCredentialInvalidation) { invalidations <- event })

	resolved := resolveAccessCredentialAsync(cache, "rc-rotate")
	_ = receiveWatchRequest(t, source.watchRequests)
	stream.send(accessCacheUpsert("uid-r", "20", firstCredential))
	if result := receiveResolveResult(t, resolved); result.err != nil {
		t.Fatal(result.err)
	}

	stream.send(accessCacheUpsert("uid-r", "21", proto.Clone(firstCredential).(*controlv1.AgentAccessCredential)))
	assertNoInvalidation(t, invalidations)

	secondCredential := accessCacheCredential("rc-rotate", 2, time.Now().Add(2*time.Hour))
	stream.send(accessCacheUpsert("uid-r", "22", secondCredential))
	updated := receiveInvalidation(t, invalidations)
	if updated.Reason != "credential-updated" || updated.Previous.AccessRevision != 1 || !updated.RoutineRenewal {
		t.Fatalf("unexpected rotation invalidation: %#v", updated)
	}
	resolvedSecond, err := cache.Resolve(context.Background(), "rc-rotate")
	if err != nil || resolvedSecond.Credential.GetAccessRevision() != 2 {
		t.Fatalf("rotated Resolve = %#v, %v", resolvedSecond.Version(), err)
	}

	stream.send(&controlv1.WatchAccessCredentialResponse{
		ResourceVersion: "23", RegistrationUid: "uid-r",
		Type: controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_TOMBSTONE,
	})
	tombstone := receiveInvalidation(t, invalidations)
	if tombstone.Reason != "credential-tombstone" || tombstone.Previous.AccessRevision != 2 {
		t.Fatalf("unexpected tombstone invalidation: %#v", tombstone)
	}
	if _, err := cache.Resolve(context.Background(), "rc-rotate"); !errors.Is(err, ErrAccessCredentialUnavailable) || !errors.Is(err, ErrAccessCredentialRevoked) {
		t.Fatalf("Resolve after tombstone error = %v", err)
	}
}

func TestRoutineAccessRenewalRequiresUnchangedAuthorityAndTrust(t *testing.T) {
	expires := time.Now().Add(time.Hour)
	old := accessCacheCredential("rc-renew", 1, expires)
	base := accessCacheCredential("rc-renew", 2, expires.Add(time.Hour))
	tests := []struct {
		name   string
		uid    string
		change func(*controlv1.AgentAccessCredential)
		want   bool
	}{
		{name: "access token renewal", uid: "uid-1", want: true},
		{name: "registration replacement", uid: "uid-2"},
		{name: "identity", uid: "uid-1", change: func(c *controlv1.AgentAccessCredential) { c.IdentityRevision++ }},
		{name: "lifecycle", uid: "uid-1", change: func(c *controlv1.AgentAccessCredential) { c.LifecycleGeneration++ }},
		{name: "route", uid: "uid-1", change: func(c *controlv1.AgentAccessCredential) { c.RouteHost = "other.test" }},
		{name: "api endpoint", uid: "uid-1", change: func(c *controlv1.AgentAccessCredential) { c.ApiPort++ }},
		{name: "server name", uid: "uid-1", change: func(c *controlv1.AgentAccessCredential) { c.TlsServerName = "other.test" }},
		{name: "CA trust", uid: "uid-1", change: func(c *controlv1.AgentAccessCredential) { c.CaBundlePem = []byte("other-ca") }},
		{name: "audience", uid: "uid-1", change: func(c *controlv1.AgentAccessCredential) { c.Audience = "other" }},
		{name: "same token", uid: "uid-1", change: func(c *controlv1.AgentAccessCredential) { c.BearerToken = old.BearerToken }},
		{name: "same revision", uid: "uid-1", change: func(c *controlv1.AgentAccessCredential) { c.AccessRevision = old.AccessRevision }},
		{name: "shorter expiry", uid: "uid-1", change: func(c *controlv1.AgentAccessCredential) { c.ExpiresAt = timestamppb.New(expires.Add(-time.Minute)) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			candidate := proto.Clone(base).(*controlv1.AgentAccessCredential)
			if tt.change != nil {
				tt.change(candidate)
			}
			got := isRoutineAccessRenewal(
				CachedAccessCredential{RegistrationUID: "uid-1", Credential: old},
				CachedAccessCredential{RegistrationUID: tt.uid, Credential: candidate},
			)
			if got != tt.want {
				t.Fatalf("routine renewal = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAccessCredentialCache_WatchFailureFailsClosedAndResumesExactCursor(t *testing.T) {
	credential := accessCacheCredential("rc-resume", 3, time.Now().Add(time.Hour))
	source := newAccessCacheFakeSource(credential)
	firstStream := newAccessCacheFakeStream()
	secondStream := newAccessCacheFakeStream()
	source.streams <- firstStream
	source.streams <- secondStream
	invalidations := make(chan AccessCredentialInvalidation, 4)
	cache, err := NewAccessCredentialCache(context.Background(), source, 4, time.Millisecond, func(event AccessCredentialInvalidation) { invalidations <- event })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cache.Close)
	available := make(chan string, 2)
	cache.SetAvailabilityHandler(func(clusterID string) { available <- clusterID })

	resolved := resolveAccessCredentialAsync(cache, "rc-resume")
	_ = receiveWatchRequest(t, source.watchRequests)
	firstStream.send(accessCacheUpsert("uid-resume", "31", credential))
	if result := receiveResolveResult(t, resolved); result.err != nil {
		t.Fatal(result.err)
	}
	if id := <-available; id != "rc-resume" {
		t.Fatalf("initial availability = %q", id)
	}
	firstStream.fail(io.ErrUnexpectedEOF)
	failed := receiveInvalidation(t, invalidations)
	if failed.Reason != "watch-unavailable" || failed.Previous.AccessRevision != 3 {
		t.Fatalf("unexpected watch failure invalidation: %#v", failed)
	}
	request := receiveWatchRequest(t, source.watchRequests)
	if request.GetAfterResourceVersion() != "31" || request.GetAfterRegistrationUid() != "uid-resume" {
		t.Fatalf("resume cursor = %#v", request)
	}
	// The server resumes with an authoritative snapshot even when no credential
	// revision changed while the transport was down.
	secondStream.send(accessCacheUpsert("uid-resume", "31", credential))
	_ = waitForAccessRevision(t, cache, "rc-resume", 3)
	select {
	case id := <-available:
		if id != "rc-resume" {
			t.Fatalf("restored availability = %q", id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("restored snapshot did not signal availability")
	}
}

func TestAccessCredentialCache_EvictionAfterWatchFailureReleasesLastAuthorization(t *testing.T) {
	one := accessCacheCredential("rc-one", 1, time.Now().Add(time.Hour))
	source := newAccessCacheFakeSource(one)
	firstStream := newAccessCacheFakeStream()
	resumedStream := newAccessCacheFakeStream()
	secondStream := newAccessCacheFakeStream()
	source.streams <- firstStream
	source.streams <- resumedStream
	source.streams <- secondStream
	invalidations := make(chan AccessCredentialInvalidation, 8)
	cache := newTestAccessCache(t, source, 1, func(event AccessCredentialInvalidation) { invalidations <- event })

	resolvedOne := resolveAccessCredentialAsync(cache, "rc-one")
	_ = receiveWatchRequest(t, source.watchRequests)
	firstStream.send(accessCacheUpsert("uid-one", "41", one))
	first := receiveResolveResult(t, resolvedOne)
	if first.err != nil {
		t.Fatal(first.err)
	}
	firstStream.fail(io.ErrUnexpectedEOF)
	failed := receiveInvalidation(t, invalidations)
	if failed.Reason != "watch-unavailable" || failed.Previous != first.snapshot.Version() || failed.AuthorizationGeneration != first.snapshot.AuthorizationGeneration {
		t.Fatalf("watch failure invalidation = %#v", failed)
	}
	_ = receiveWatchRequest(t, source.watchRequests)

	two := accessCacheCredential("rc-two", 1, time.Now().Add(time.Hour))
	source.mu.Lock()
	source.getResponse = &controlv1.GetAccessCredentialResponse{Credential: two}
	source.mu.Unlock()
	resolvedTwo := resolveAccessCredentialAsync(cache, "rc-two")
	_ = receiveWatchRequest(t, source.watchRequests)
	secondStream.send(accessCacheUpsert("uid-two", "42", two))
	if result := receiveResolveResult(t, resolvedTwo); result.err != nil {
		t.Fatal(result.err)
	}
	evicted := receiveInvalidation(t, invalidations)
	if evicted.Reason != "capacity-evicted" || evicted.Previous != failed.Previous || evicted.AuthorizationGeneration != failed.AuthorizationGeneration {
		t.Fatalf("snapshot-less eviction invalidation = %#v", evicted)
	}
}

func TestAccessCredentialCache_EvictionAfterUnusedResnapshotIncludesLatestGeneration(t *testing.T) {
	one := accessCacheCredential("rc-one", 1, time.Now().Add(time.Hour))
	source := newAccessCacheFakeSource(one)
	firstStream := newAccessCacheFakeStream()
	resumedStream := newAccessCacheFakeStream()
	secondStream := newAccessCacheFakeStream()
	source.streams <- firstStream
	source.streams <- resumedStream
	source.streams <- secondStream
	invalidations := make(chan AccessCredentialInvalidation, 8)
	cache := newTestAccessCache(t, source, 1, func(event AccessCredentialInvalidation) { invalidations <- event })

	firstResult := resolveAccessCredentialAsync(cache, "rc-one")
	_ = receiveWatchRequest(t, source.watchRequests)
	firstStream.send(accessCacheUpsert("uid-one", "41", one))
	first := receiveResolveResult(t, firstResult)
	if first.err != nil {
		t.Fatal(first.err)
	}
	firstStream.fail(io.ErrUnexpectedEOF)
	failure := receiveInvalidation(t, invalidations)
	if failure.Reason != "watch-unavailable" {
		t.Fatalf("failure invalidation = %#v", failure)
	}
	_ = receiveWatchRequest(t, source.watchRequests)
	resumedStream.send(accessCacheUpsert("uid-one", "42", one))
	resumed := waitForAccessRevision(t, cache, "rc-one", 1)
	if resumed.AuthorizationGeneration <= first.snapshot.AuthorizationGeneration {
		t.Fatalf("resnapshot generation = %d, first = %d", resumed.AuthorizationGeneration, first.snapshot.AuthorizationGeneration)
	}

	two := accessCacheCredential("rc-two", 1, time.Now().Add(time.Hour))
	source.mu.Lock()
	source.getResponse = &controlv1.GetAccessCredentialResponse{Credential: two}
	source.mu.Unlock()
	secondResult := resolveAccessCredentialAsync(cache, "rc-two")
	_ = receiveWatchRequest(t, source.watchRequests)
	secondStream.send(accessCacheUpsert("uid-two", "43", two))
	if result := receiveResolveResult(t, secondResult); result.err != nil {
		t.Fatal(result.err)
	}
	evicted := receiveInvalidation(t, invalidations)
	if evicted.Reason != "capacity-evicted" || evicted.Previous != resumed.Version() || evicted.AuthorizationGeneration != resumed.AuthorizationGeneration {
		t.Fatalf("resnapshot eviction invalidation = %#v", evicted)
	}
}

func TestAccessCredentialCache_InvalidWatchEventDoesNotAdvanceResumeCursor(t *testing.T) {
	credential := accessCacheCredential("rc-invalid", 3, time.Now().Add(time.Hour))
	source := newAccessCacheFakeSource(credential)
	firstStream := newAccessCacheFakeStream()
	secondStream := newAccessCacheFakeStream()
	source.streams <- firstStream
	source.streams <- secondStream
	cache, err := NewAccessCredentialCache(context.Background(), source, 4, time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cache.Close)

	resolved := resolveAccessCredentialAsync(cache, "rc-invalid")
	_ = receiveWatchRequest(t, source.watchRequests)
	firstStream.send(accessCacheUpsert("uid-invalid", "31", credential))
	if result := receiveResolveResult(t, resolved); result.err != nil {
		t.Fatal(result.err)
	}
	malformed := accessCacheUpsert("uid-invalid", "32", credential)
	malformed.Credential.BearerToken = ""
	firstStream.send(malformed)

	request := receiveWatchRequest(t, source.watchRequests)
	if request.GetAfterResourceVersion() != "31" || request.GetAfterRegistrationUid() != "uid-invalid" {
		t.Fatalf("resume cursor after malformed event = %#v", request)
	}
	secondStream.send(accessCacheUpsert("uid-invalid", "33", accessCacheCredential("rc-invalid", 4, time.Now().Add(time.Hour))))
	_ = waitForAccessRevision(t, cache, "rc-invalid", 4)
}

func TestAccessCredentialCache_RefreshCoalescesAndCapacityEvicts(t *testing.T) {
	one := accessCacheCredential("rc-one", 1, time.Now().Add(time.Hour))
	source := newAccessCacheFakeSource(one)
	streamOne := newAccessCacheFakeStream()
	streamRefresh := newAccessCacheFakeStream()
	streamTwo := newAccessCacheFakeStream()
	source.streams <- streamOne
	source.streams <- streamRefresh
	source.streams <- streamTwo
	invalidations := make(chan AccessCredentialInvalidation, 8)
	cache := newTestAccessCache(t, source, 1, func(event AccessCredentialInvalidation) { invalidations <- event })

	resolvedOne := resolveAccessCredentialAsync(cache, "rc-one")
	_ = receiveWatchRequest(t, source.watchRequests)
	streamOne.send(accessCacheUpsert("uid-one", "41", one))
	first := receiveResolveResult(t, resolvedOne)
	if first.err != nil {
		t.Fatal(first.err)
	}
	if !cache.Refresh("rc-one", first.snapshot.Version()) {
		t.Fatal("first exact-version Refresh was ignored")
	}
	if cache.Refresh("rc-one", first.snapshot.Version()) {
		t.Fatal("duplicate Refresh replaced the pending entry")
	}
	refreshInvalidation := receiveInvalidation(t, invalidations)
	if refreshInvalidation.Reason != "api-unauthorized" {
		t.Fatalf("refresh reason = %q", refreshInvalidation.Reason)
	}
	_ = receiveWatchRequest(t, source.watchRequests)
	refreshed := accessCacheCredential("rc-one", 2, time.Now().Add(time.Hour))
	streamRefresh.send(accessCacheUpsert("uid-one", "42", refreshed))
	_ = waitForAccessRevision(t, cache, "rc-one", 2)

	source.mu.Lock()
	source.getResponse = &controlv1.GetAccessCredentialResponse{Credential: accessCacheCredential("rc-two", 1, time.Now().Add(time.Hour))}
	source.mu.Unlock()
	resolvedTwo := resolveAccessCredentialAsync(cache, "rc-two")
	_ = receiveWatchRequest(t, source.watchRequests)
	streamTwo.send(accessCacheUpsert("uid-two", "50", accessCacheCredential("rc-two", 1, time.Now().Add(time.Hour))))
	if result := receiveResolveResult(t, resolvedTwo); result.err != nil {
		t.Fatal(result.err)
	}
	evicted := receiveInvalidation(t, invalidations)
	if evicted.ClusterID != "rc-one" || evicted.Reason != "capacity-evicted" || evicted.Previous.AccessRevision != 2 {
		t.Fatalf("unexpected capacity invalidation: %#v", evicted)
	}
}

func TestAccessCredentialCache_UnauthorizedVersionPinsCapacityUntilRotation(t *testing.T) {
	one := accessCacheCredential("rc-one", 1, time.Now().Add(time.Hour))
	source := newAccessCacheFakeSource(one)
	initialStream := newAccessCacheFakeStream()
	refreshStream := newAccessCacheFakeStream()
	secondStream := newAccessCacheFakeStream()
	source.streams <- initialStream
	source.streams <- refreshStream
	source.streams <- secondStream
	invalidations := make(chan AccessCredentialInvalidation, 8)
	cache := newTestAccessCache(t, source, 1, func(event AccessCredentialInvalidation) { invalidations <- event })

	firstResult := resolveAccessCredentialAsync(cache, "rc-one")
	_ = receiveWatchRequest(t, source.watchRequests)
	initialStream.send(accessCacheUpsert("uid-one", "41", one))
	first := receiveResolveResult(t, firstResult)
	if first.err != nil || !cache.Refresh("rc-one", first.snapshot.Version()) {
		t.Fatalf("initial resolve/refresh = %#v", first)
	}
	if event := receiveInvalidation(t, invalidations); event.Reason != "api-unauthorized" {
		t.Fatalf("refresh invalidation = %#v", event)
	}
	_ = receiveWatchRequest(t, source.watchRequests)
	rejectedResult := resolveAccessCredentialAsync(cache, "rc-one")
	refreshStream.send(accessCacheUpsert("uid-one", "42", one))
	if result := receiveResolveResult(t, rejectedResult); !errors.Is(result.err, ErrAccessCredentialUnavailable) || !errors.Is(result.err, ErrAccessCredentialRejected) {
		t.Fatalf("same-version authoritative resnapshot = %#v", result)
	}
	if _, err := cache.Resolve(context.Background(), "rc-two"); !errors.Is(err, ErrAccessCredentialCacheCapacity) {
		t.Fatalf("new cluster with only pinned cache entry error = %v", err)
	}
	if cache.Refresh("rc-one", first.snapshot.Version()) {
		t.Fatal("rejected version was refreshed again")
	}

	rotated := accessCacheCredential("rc-one", 2, time.Now().Add(time.Hour))
	refreshStream.send(accessCacheUpsert("uid-one", "43", rotated))
	_ = waitForAccessRevision(t, cache, "rc-one", 2)
	two := accessCacheCredential("rc-two", 1, time.Now().Add(time.Hour))
	source.mu.Lock()
	source.getResponse = &controlv1.GetAccessCredentialResponse{Credential: two}
	source.mu.Unlock()
	secondResult := resolveAccessCredentialAsync(cache, "rc-two")
	_ = receiveWatchRequest(t, source.watchRequests)
	secondStream.send(accessCacheUpsert("uid-two", "44", two))
	if result := receiveResolveResult(t, secondResult); result.err != nil {
		t.Fatalf("new cluster after rotation: %v", result.err)
	}
	if event := receiveInvalidation(t, invalidations); event.Reason != "capacity-evicted" || event.Previous.AccessRevision != 2 {
		t.Fatalf("post-rotation eviction = %#v", event)
	}
}

// A background resolve (the leader's health check) never evicts another
// cluster: a full cache refuses it, and the resident entry stays usable.
func TestAccessCredentialCache_WithoutCapacityEvictionNeverEvicts(t *testing.T) {
	one := accessCacheCredential("rc-one", 1, time.Now().Add(time.Hour))
	source := newAccessCacheFakeSource(one)
	stream := newAccessCacheFakeStream()
	source.streams <- stream
	invalidations := make(chan AccessCredentialInvalidation, 8)
	cache := newTestAccessCache(t, source, 1, func(event AccessCredentialInvalidation) { invalidations <- event })

	resolved := resolveAccessCredentialAsync(cache, "rc-one")
	_ = receiveWatchRequest(t, source.watchRequests)
	stream.send(accessCacheUpsert("uid-one", "41", one))
	if result := receiveResolveResult(t, resolved); result.err != nil {
		t.Fatal(result.err)
	}

	background := WithoutCapacityEviction(context.Background())
	if _, err := cache.Resolve(background, "rc-two"); !errors.Is(err, ErrAccessCredentialCacheCapacity) {
		t.Fatalf("background resolve into a full cache error = %v", err)
	}
	assertNoInvalidation(t, invalidations)
	if !cache.HasCurrent("rc-one") {
		t.Fatal("the resident entry was evicted")
	}
	if snapshot, err := cache.Resolve(background, "rc-one"); err != nil || snapshot.Version().AccessRevision != 1 {
		t.Fatalf("background resolve of a resident entry = %#v, %v", snapshot, err)
	}
}

func TestAccessCredentialCache_ConcurrentCapacityCannotEvictPendingUnauthorized(t *testing.T) {
	one := accessCacheCredential("rc-one", 1, time.Now().Add(time.Hour))
	source := newAccessCacheFakeSource(one)
	initialStream := newAccessCacheFakeStream()
	refreshStream := newAccessCacheFakeStream()
	source.streams <- initialStream
	source.streams <- refreshStream
	callbackStarted := make(chan struct{})
	releaseCallback := make(chan struct{})
	cache := newTestAccessCache(t, source, 1, func(event AccessCredentialInvalidation) {
		if event.Reason == "api-unauthorized" {
			close(callbackStarted)
			<-releaseCallback
		}
	})
	t.Cleanup(func() {
		select {
		case <-releaseCallback:
		default:
			close(releaseCallback)
		}
	})

	firstResult := resolveAccessCredentialAsync(cache, "rc-one")
	_ = receiveWatchRequest(t, source.watchRequests)
	initialStream.send(accessCacheUpsert("uid-one", "41", one))
	first := receiveResolveResult(t, firstResult)
	if first.err != nil {
		t.Fatal(first.err)
	}
	refreshed := make(chan bool, 1)
	go func() { refreshed <- cache.Refresh("rc-one", first.snapshot.Version()) }()
	select {
	case <-callbackStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("401 invalidation callback did not start")
	}
	if _, err := cache.Resolve(context.Background(), "rc-two"); !errors.Is(err, ErrAccessCredentialCacheCapacity) {
		t.Fatalf("concurrent capacity error = %v", err)
	}
	close(releaseCallback)
	if !<-refreshed {
		t.Fatal("Refresh did not finish")
	}
}

func TestAccessCredentialCache_CapacityEvictsUnpinnedBeforeUnauthorized(t *testing.T) {
	one := accessCacheCredential("rc-one", 1, time.Now().Add(time.Hour))
	two := accessCacheCredential("rc-two", 1, time.Now().Add(time.Hour))
	three := accessCacheCredential("rc-three", 1, time.Now().Add(time.Hour))
	source := newAccessCacheFakeSource(one)
	initialOne := newAccessCacheFakeStream()
	initialTwo := newAccessCacheFakeStream()
	refreshOne := newAccessCacheFakeStream()
	initialThree := newAccessCacheFakeStream()
	for _, stream := range []*accessCacheFakeStream{initialOne, initialTwo, refreshOne, initialThree} {
		source.streams <- stream
	}
	invalidations := make(chan AccessCredentialInvalidation, 8)
	cache := newTestAccessCache(t, source, 2, func(event AccessCredentialInvalidation) { invalidations <- event })

	firstResult := resolveAccessCredentialAsync(cache, "rc-one")
	_ = receiveWatchRequest(t, source.watchRequests)
	initialOne.send(accessCacheUpsert("uid-one", "41", one))
	first := receiveResolveResult(t, firstResult)
	if first.err != nil {
		t.Fatal(first.err)
	}
	source.mu.Lock()
	source.getResponse = &controlv1.GetAccessCredentialResponse{Credential: two}
	source.mu.Unlock()
	secondResult := resolveAccessCredentialAsync(cache, "rc-two")
	_ = receiveWatchRequest(t, source.watchRequests)
	initialTwo.send(accessCacheUpsert("uid-two", "42", two))
	if result := receiveResolveResult(t, secondResult); result.err != nil {
		t.Fatal(result.err)
	}
	source.mu.Lock()
	source.getResponse = &controlv1.GetAccessCredentialResponse{Credential: one}
	source.mu.Unlock()
	if !cache.Refresh("rc-one", first.snapshot.Version()) {
		t.Fatal("401 refresh ignored")
	}
	if event := receiveInvalidation(t, invalidations); event.Reason != "api-unauthorized" {
		t.Fatalf("refresh invalidation = %#v", event)
	}
	_ = receiveWatchRequest(t, source.watchRequests)
	rejectedResult := resolveAccessCredentialAsync(cache, "rc-one")
	refreshOne.send(accessCacheUpsert("uid-one", "44", one))
	if result := receiveResolveResult(t, rejectedResult); !errors.Is(result.err, ErrAccessCredentialUnavailable) {
		t.Fatalf("401-rejected snapshot = %#v", result)
	}

	source.mu.Lock()
	source.getResponse = &controlv1.GetAccessCredentialResponse{Credential: three}
	source.mu.Unlock()
	thirdResult := resolveAccessCredentialAsync(cache, "rc-three")
	_ = receiveWatchRequest(t, source.watchRequests)
	initialThree.send(accessCacheUpsert("uid-three", "43", three))
	if result := receiveResolveResult(t, thirdResult); result.err != nil {
		t.Fatal(result.err)
	}
	if event := receiveInvalidation(t, invalidations); event.ClusterID != "rc-two" || event.Reason != "capacity-evicted" {
		t.Fatalf("wrong cache entry evicted under pressure: %#v", event)
	}
	if _, err := cache.Resolve(context.Background(), "rc-one"); err == nil {
		t.Fatal("401-rejected cache entry became usable")
	}
}

func TestAccessCredentialCache_RefreshResumeSeesDeletedRegistrationAndUnpins(t *testing.T) {
	one := accessCacheCredential("rc-one", 1, time.Now().Add(time.Hour))
	source := newAccessCacheFakeSource(one)
	initialStream := newAccessCacheFakeStream()
	refreshStream := newAccessCacheFakeStream()
	secondStream := newAccessCacheFakeStream()
	source.streams <- initialStream
	source.streams <- refreshStream
	source.streams <- secondStream
	invalidations := make(chan AccessCredentialInvalidation, 8)
	cache := newTestAccessCache(t, source, 1, func(event AccessCredentialInvalidation) { invalidations <- event })

	firstResult := resolveAccessCredentialAsync(cache, "rc-one")
	_ = receiveWatchRequest(t, source.watchRequests)
	initialStream.send(accessCacheUpsert("uid-one", "41", one))
	first := receiveResolveResult(t, firstResult)
	if first.err != nil || !cache.Refresh("rc-one", first.snapshot.Version()) {
		t.Fatalf("initial resolve/refresh = %#v", first)
	}
	if event := receiveInvalidation(t, invalidations); event.Reason != "api-unauthorized" {
		t.Fatalf("refresh invalidation = %#v", event)
	}
	request := receiveWatchRequest(t, source.watchRequests)
	if request.GetAfterRegistrationUid() != "uid-one" || request.GetAfterResourceVersion() != "41" {
		t.Fatalf("401 refresh watch lost the incarnation cursor: %#v", request)
	}
	if gets, _ := source.calls(); gets != 1 {
		t.Fatalf("401 refresh performed non-resync Get: %d", gets)
	}
	refreshStream.send(&controlv1.WatchAccessCredentialResponse{
		Type:            controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_DELETED,
		ClusterId:       "rc-one",
		RegistrationUid: "uid-one",
		ResourceVersion: "41",
		Resync:          true,
	})
	if event := receiveInvalidation(t, invalidations); event.Reason != "registration-deleted" {
		t.Fatalf("deleted registration invalidation = %#v", event)
	}
	if _, err := cache.Resolve(context.Background(), "rc-one"); !errors.Is(err, ErrAccessCredentialDeleted) {
		t.Fatalf("deleted registration Resolve error = %v", err)
	}

	two := accessCacheCredential("rc-two", 1, time.Now().Add(time.Hour))
	source.mu.Lock()
	source.getResponse = &controlv1.GetAccessCredentialResponse{Credential: two}
	source.mu.Unlock()
	secondResult := resolveAccessCredentialAsync(cache, "rc-two")
	_ = receiveWatchRequest(t, source.watchRequests)
	secondStream.send(accessCacheUpsert("uid-two", "42", two))
	if result := receiveResolveResult(t, secondResult); result.err != nil {
		t.Fatalf("terminal 401 entry still pinned capacity: %v", result.err)
	}
}

func TestAccessCredentialCache_InFlightLeasePreventsLate401Eviction(t *testing.T) {
	one := accessCacheCredential("rc-one", 1, time.Now().Add(time.Hour))
	source := newAccessCacheFakeSource(one)
	initialStream := newAccessCacheFakeStream()
	refreshStream := newAccessCacheFakeStream()
	source.streams <- initialStream
	source.streams <- refreshStream
	cache := newTestAccessCache(t, source, 1, nil)

	firstResult := resolveAccessCredentialAsync(cache, "rc-one")
	_ = receiveWatchRequest(t, source.watchRequests)
	initialStream.send(accessCacheUpsert("uid-one", "41", one))
	first := receiveResolveResult(t, firstResult)
	if first.err != nil {
		t.Fatal(first.err)
	}
	grant, err := cache.BeginRequest("rc-one", first.snapshot.Version(), first.snapshot.AuthorizationGeneration)
	if err != nil {
		t.Fatal(err)
	}
	finish := grant.Finish
	defer finish()
	if _, err := cache.Resolve(context.Background(), "rc-two"); !errors.Is(err, ErrAccessCredentialCacheCapacity) {
		t.Fatalf("in-flight request allowed capacity eviction: %v", err)
	}
	if !cache.Refresh("rc-one", first.snapshot.Version()) {
		t.Fatal("late 401 failed to pin active entry")
	}
	finish()
	if _, err := cache.Resolve(context.Background(), "rc-two"); !errors.Is(err, ErrAccessCredentialCacheCapacity) {
		t.Fatalf("401 pin lost after request finished: %v", err)
	}
	if _, err := cache.BeginRequest("rc-one", first.snapshot.Version(), first.snapshot.AuthorizationGeneration); !errors.Is(err, ErrAccessCredentialUnavailable) {
		t.Fatalf("stale snapshot began request after 401: %v", err)
	}
}

func TestAccessCredentialCache_InFlight401AfterWatchFailurePinsSameVersion(t *testing.T) {
	one := accessCacheCredential("rc-one", 1, time.Now().Add(time.Hour))
	source := newAccessCacheFakeSource(one)
	initialStream := newAccessCacheFakeStream()
	resumedStream := newAccessCacheFakeStream()
	source.streams <- initialStream
	source.streams <- resumedStream
	invalidations := make(chan AccessCredentialInvalidation, 8)
	cache := newTestAccessCache(t, source, 1, func(event AccessCredentialInvalidation) { invalidations <- event })

	firstResult := resolveAccessCredentialAsync(cache, "rc-one")
	_ = receiveWatchRequest(t, source.watchRequests)
	initialStream.send(accessCacheUpsert("uid-one", "41", one))
	first := receiveResolveResult(t, firstResult)
	if first.err != nil {
		t.Fatal(first.err)
	}
	grant, err := cache.BeginRequest("rc-one", first.snapshot.Version(), first.snapshot.AuthorizationGeneration)
	if err != nil {
		t.Fatal(err)
	}
	finish := grant.Finish
	defer finish()
	initialStream.fail(io.ErrUnexpectedEOF)
	if event := receiveInvalidation(t, invalidations); event.Reason != "watch-unavailable" {
		t.Fatalf("watch failure invalidation = %#v", event)
	}
	if !cache.Refresh("rc-one", first.snapshot.Version()) {
		t.Fatal("401 after watch failure failed to pin the in-flight version")
	}
	if event := receiveInvalidation(t, invalidations); event.Reason != "api-unauthorized" {
		t.Fatalf("late 401 invalidation = %#v", event)
	}
	finish()
	if _, err := cache.Resolve(context.Background(), "rc-two"); !errors.Is(err, ErrAccessCredentialCacheCapacity) {
		t.Fatalf("watch-failure 401 pin lost to capacity: %v", err)
	}
	_ = receiveWatchRequest(t, source.watchRequests)
	resumedStream.send(accessCacheUpsert("uid-one", "42", one))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cache.mu.Lock()
		entry := cache.entries["rc-one"]
		rejected := entry != nil && entry.snapshot == nil && entry.err != nil && strings.Contains(entry.err.Error(), "version was rejected")
		cache.mu.Unlock()
		if rejected {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("same-version resnapshot was not rejected after late 401")
}

func TestAccessCredentialCache_RegistrationReplacementAndExpiryFailClosed(t *testing.T) {
	credential := accessCacheCredential("rc-terminal", 1, time.Now().Add(time.Hour))
	source := newAccessCacheFakeSource(credential)
	stream := newAccessCacheFakeStream()
	source.streams <- stream
	invalidations := make(chan AccessCredentialInvalidation, 4)
	cache := newTestAccessCache(t, source, 2, func(event AccessCredentialInvalidation) { invalidations <- event })

	resolved := resolveAccessCredentialAsync(cache, "rc-terminal")
	_ = receiveWatchRequest(t, source.watchRequests)
	stream.send(accessCacheUpsert("uid-old", "60", credential))
	if result := receiveResolveResult(t, resolved); result.err != nil {
		t.Fatal(result.err)
	}
	stream.send(accessCacheUpsert("uid-new", "61", credential))
	replaced := receiveInvalidation(t, invalidations)
	if replaced.Reason != "registration-replaced" || replaced.Previous.RegistrationUID != "uid-old" {
		t.Fatalf("unexpected replacement invalidation: %#v", replaced)
	}
	if _, err := cache.Resolve(context.Background(), "rc-terminal"); !errors.Is(err, ErrAccessCredentialDeleted) {
		t.Fatalf("Resolve after replacement error = %v", err)
	}

	expiring := accessCacheCredential("rc-expiry", 1, time.Now().Add(time.Second))
	source.mu.Lock()
	source.getResponse = &controlv1.GetAccessCredentialResponse{Credential: expiring}
	source.mu.Unlock()
	expiryStream := newAccessCacheFakeStream()
	source.streams <- expiryStream
	expiryResolve := resolveAccessCredentialAsync(cache, "rc-expiry")
	_ = receiveWatchRequest(t, source.watchRequests)
	expiryStream.send(accessCacheUpsert("uid-expiry", "70", expiring))
	if result := receiveResolveResult(t, expiryResolve); result.err != nil {
		t.Fatal(result.err)
	}
	expired := receiveInvalidation(t, invalidations)
	if expired.ClusterID != "rc-expiry" || expired.Reason != "credential-expired" {
		t.Fatalf("unexpected expiry invalidation: %#v", expired)
	}
	if _, err := cache.Resolve(context.Background(), "rc-expiry"); !errors.Is(err, ErrAccessCredentialUnavailable) ||
		!errors.Is(err, ErrAccessCredentialExpired) {
		t.Fatalf("Resolve after expiry error = %v, want unavailable and expired", err)
	}
}

func TestAccessCredentialCache_CloseRacingFirstResolveDrainsWatcher(t *testing.T) {
	for range 50 {
		credential := accessCacheCredential("rc-close", 1, time.Now().Add(time.Hour))
		source := newAccessCacheFakeSource(credential)
		stream := newAccessCacheFakeStream()
		source.streams <- stream
		cache, err := NewAccessCredentialCache(context.Background(), source, 1, time.Millisecond, nil)
		if err != nil {
			t.Fatal(err)
		}
		resolved := resolveAccessCredentialAsync(cache, "rc-close")
		cache.Close()
		result := receiveResolveResult(t, resolved)
		if result.err == nil {
			t.Fatal("Resolve racing Close unexpectedly succeeded")
		}
	}
}

type accessCacheResolveResult struct {
	snapshot CachedAccessCredential
	err      error
}

func resolveAccessCredentialAsync(cache *AccessCredentialCache, clusterID string) <-chan accessCacheResolveResult {
	result := make(chan accessCacheResolveResult, 1)
	go func() {
		snapshot, err := cache.Resolve(context.Background(), clusterID)
		result <- accessCacheResolveResult{snapshot: snapshot, err: err}
	}()
	return result
}

func receiveResolveResult(t *testing.T, result <-chan accessCacheResolveResult) accessCacheResolveResult {
	t.Helper()
	select {
	case resolved := <-result:
		return resolved
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Resolve")
		return accessCacheResolveResult{}
	}
}

func newTestAccessCache(t *testing.T, source AccessCredentialSource, capacity int, onInvalidate AccessCredentialInvalidationFunc) *AccessCredentialCache {
	t.Helper()
	cache, err := NewAccessCredentialCache(context.Background(), source, capacity, time.Millisecond, onInvalidate)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cache.Close)
	return cache
}

func accessCacheCredential(clusterID string, revision uint64, expiresAt time.Time) *controlv1.AgentAccessCredential {
	return &controlv1.AgentAccessCredential{
		SchemaVersion:       1,
		ClusterId:           clusterID,
		State:               controlv1.AccessCredentialState_ACCESS_CREDENTIAL_STATE_CURRENT,
		AccessRevision:      revision,
		IdentityRevision:    7,
		LifecycleGeneration: 9,
		RouteHost:           "route-" + clusterID + ".tunnel.test",
		ApiHost:             "kubernetes.default.svc",
		ApiPort:             443,
		TlsServerName:       "kubernetes.default.svc",
		CaBundlePem:         []byte("test-ca"),
		BearerToken:         "token-" + string(rune('0'+revision)),
		ExpiresAt:           timestamppb.New(expiresAt),
		Audience:            "https://kubernetes.default.svc",
	}
}

func accessCacheUpsert(uid, resourceVersion string, credential *controlv1.AgentAccessCredential) *controlv1.WatchAccessCredentialResponse {
	credentialClone := proto.Clone(credential).(*controlv1.AgentAccessCredential)
	credentialClone.ResourceVersion = resourceVersion
	return &controlv1.WatchAccessCredentialResponse{
		ResourceVersion:     resourceVersion,
		Type:                controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_UPSERTED,
		Credential:          credentialClone,
		ClusterId:           credential.GetClusterId(),
		AccessRevision:      credential.GetAccessRevision(),
		IdentityRevision:    credential.GetIdentityRevision(),
		LifecycleGeneration: credential.GetLifecycleGeneration(),
		RegistrationUid:     uid,
	}
}

func receiveWatchRequest(t *testing.T, requests <-chan *controlv1.WatchAccessCredentialRequest) *controlv1.WatchAccessCredentialRequest {
	t.Helper()
	select {
	case request := <-requests:
		return request
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for watch request")
		return nil
	}
}

func receiveInvalidation(t *testing.T, invalidations <-chan AccessCredentialInvalidation) AccessCredentialInvalidation {
	t.Helper()
	select {
	case invalidation := <-invalidations:
		return invalidation
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for invalidation")
		return AccessCredentialInvalidation{}
	}
}

func waitForAccessRevision(t *testing.T, cache *AccessCredentialCache, clusterID string, revision uint64) CachedAccessCredential {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snapshot, err := cache.Resolve(context.Background(), clusterID)
		if err == nil && snapshot.Credential.GetAccessRevision() == revision {
			return snapshot
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for access revision %d", revision)
	return CachedAccessCredential{}
}

func assertNoInvalidation(t *testing.T, invalidations <-chan AccessCredentialInvalidation) {
	t.Helper()
	select {
	case invalidation := <-invalidations:
		t.Fatalf("unexpected invalidation: %#v", invalidation)
	case <-time.After(25 * time.Millisecond):
	}
}
