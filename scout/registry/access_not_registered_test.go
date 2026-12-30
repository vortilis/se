// access_not_registered_test.go pins the "not registered" answer end to end on
// the registry side: the watch's initial snapshot answers a missing
// registration with NotFound and CLUSTER_NOT_REGISTERED, like the plain read
// (access_service_test.go), and Scout's access cache answers it with
// ErrClusterNotRegistered — without passing the registry's gRPC status on, so
// the provider can answer the core's missing-cluster error — while such a key
// takes no slot, keeps no watch, is remembered for the hold (bounded, forgotten
// once a credential arrives) and never evicts a registered cluster; concurrent
// probes share one registry read, and a full cache with nothing to evict asks
// none (access_cache_unregistered.go). Only a NotFound naming the registration
// object counts as not registered.
package registry

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
)

func TestService_WatchOfAnUnregisteredClusterCarriesItsReason(t *testing.T) {
	missing := fmt.Errorf("%w: %w", ErrClusterNotRegistered,
		apierrors.NewNotFound(schema.GroupResource{Resource: "remoteclusterregistrations"}, "rc-ghost"))
	service := newTestRegistryServiceWithOptions(t, &scriptedStore{}, WithAccessCredentialStore(&accessStoreStub{snapshotErr: missing}))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := service.WatchAccessCredential(&controlv1.WatchAccessCredentialRequest{ClusterId: "rc-ghost"}, newAccessWatchTestStream(ctx))
	if status.Code(err) != codes.NotFound || tunnelwire.ReasonOf(err) != tunnelwire.ReasonClusterNotRegistered {
		t.Fatalf("watch of a missing registration = %v (reason %q), want NotFound with CLUSTER_NOT_REGISTERED", err, tunnelwire.ReasonOf(err))
	}
}

func notRegisteredStatus() error {
	return tunnelwire.Error(codes.NotFound, tunnelwire.ReasonClusterNotRegistered, "cluster is not registered")
}

// ghostAwareSource is a registry without the registration of ghost, counting
// the calls for it; every other cluster goes to the wrapped source.
type ghostAwareSource struct {
	AccessCredentialSource
	ghost   string
	gets    atomic.Int64
	watches atomic.Int64
}

func (s *ghostAwareSource) GetAccessCredential(ctx context.Context, clusterID string) (*controlv1.GetAccessCredentialResponse, error) {
	if clusterID == s.ghost {
		s.gets.Add(1)
		return nil, notRegisteredStatus()
	}
	return s.AccessCredentialSource.GetAccessCredential(ctx, clusterID)
}

func (s *ghostAwareSource) WatchAccessCredential(ctx context.Context, request *controlv1.WatchAccessCredentialRequest) (AccessCredentialStream, error) {
	if request.GetClusterId() == s.ghost {
		s.watches.Add(1)
		return nil, notRegisteredStatus()
	}
	return s.AccessCredentialSource.WatchAccessCredential(ctx, request)
}

func (c *AccessCredentialCache) entryCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// An unregistered cluster gets the sentinel without the registry's gRPC
// status, leaves the cache at once — no slot, no watch retrying — and a
// repeated probe within the hold reaches the registry no more.
func TestAccessCredentialCache_UnregisteredClusterLeavesNothingBehind(t *testing.T) {
	source := &ghostAwareSource{AccessCredentialSource: newAccessCacheFakeSource(nil), ghost: "rc-ghost"}
	cache := newTestAccessCache(t, source, 4, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := cache.Resolve(ctx, "rc-ghost")
	if !errors.Is(err, ErrClusterNotRegistered) || !errors.Is(err, ErrAccessCredentialUnavailable) {
		t.Fatalf("Resolve = %v, want unavailable because not registered", err)
	}
	if _, ok := status.FromError(err); ok {
		t.Fatalf("Resolve = %v carries the registry's gRPC status", err)
	}
	if n := cache.entryCount(); n != 0 {
		t.Fatalf("entries = %d, want none: an unregistered cluster takes no slot", n)
	}
	gets, watches := source.gets.Load(), source.watches.Load()
	for range 20 {
		if _, err := cache.Resolve(ctx, "rc-ghost"); !errors.Is(err, ErrClusterNotRegistered) {
			t.Fatalf("a repeated probe = %v, want not registered", err)
		}
	}
	time.Sleep(100 * time.Millisecond) // a watch left running would retry meanwhile
	if source.gets.Load() != gets || source.watches.Load() != watches {
		t.Fatalf("registry calls grew from %d/%d to %d/%d: no watch may stay, and the answer is remembered",
			gets, watches, source.gets.Load(), source.watches.Load())
	}
}

// At a full cache a probe of an unregistered key evicts nothing: the resident
// cluster keeps its credential and its sessions.
func TestAccessCredentialCache_UnregisteredProbeNeverEvicts(t *testing.T) {
	one := accessCacheCredential("rc-one", 1, time.Now().Add(time.Hour))
	fake := newAccessCacheFakeSource(one)
	stream := newAccessCacheFakeStream()
	fake.streams <- stream
	source := &ghostAwareSource{AccessCredentialSource: fake, ghost: "rc-ghost"}
	invalidations := make(chan AccessCredentialInvalidation, 8)
	cache := newTestAccessCache(t, source, 1, func(event AccessCredentialInvalidation) { invalidations <- event })

	resolved := resolveAccessCredentialAsync(cache, "rc-one")
	_ = receiveWatchRequest(t, fake.watchRequests)
	stream.send(accessCacheUpsert("uid-one", "41", one))
	if result := receiveResolveResult(t, resolved); result.err != nil {
		t.Fatal(result.err)
	}

	if _, err := cache.Resolve(context.Background(), "rc-ghost"); !errors.Is(err, ErrClusterNotRegistered) {
		t.Fatalf("probe into a full cache = %v, want not registered", err)
	}
	assertNoInvalidation(t, invalidations)
	if !cache.HasCurrent("rc-one") {
		t.Fatal("the probe evicted the resident cluster")
	}
	if source.gets.Load() != 1 || source.watches.Load() != 0 {
		t.Fatalf("registry calls for the probe = %d reads, %d watches; want one read, no watch", source.gets.Load(), source.watches.Load())
	}
}

// A full cache with nothing it may evict (the slot is in use) answers its
// capacity error without asking the registry: no answer could change it.
func TestAccessCredentialCache_FullCacheWithNothingToEvictAsksNoRegistry(t *testing.T) {
	one := accessCacheCredential("rc-one", 1, time.Now().Add(time.Hour))
	fake := newAccessCacheFakeSource(one)
	stream := newAccessCacheFakeStream()
	fake.streams <- stream
	source := &ghostAwareSource{AccessCredentialSource: fake, ghost: "rc-ghost"}
	cache := newTestAccessCache(t, source, 1, nil)
	resolved := resolveAccessCredentialAsync(cache, "rc-one")
	_ = receiveWatchRequest(t, fake.watchRequests)
	stream.send(accessCacheUpsert("uid-one", "41", one))
	first := receiveResolveResult(t, resolved)
	if first.err != nil {
		t.Fatal(first.err)
	}
	grant, err := cache.BeginRequest("rc-one", first.snapshot.Version(), first.snapshot.AuthorizationGeneration)
	if err != nil {
		t.Fatal(err)
	}
	defer grant.Finish()

	before, _ := fake.calls()
	for _, key := range []string{"rc-two", "rc-two", "rc-ghost"} {
		if _, err := cache.Resolve(context.Background(), key); !errors.Is(err, ErrAccessCredentialCacheCapacity) {
			t.Fatalf("Resolve(%s) into a pinned cache = %v, want the capacity error", key, err)
		}
	}
	if after, _ := fake.calls(); after != before || source.gets.Load() != 0 {
		t.Fatalf("registry reads = %d + %d, want none", after-before, source.gets.Load())
	}
}

// gatedGhostSource holds every read of the ghost until gate closes, counting
// the reads that began.
type gatedGhostSource struct {
	*ghostAwareSource
	gate    chan struct{}
	entered atomic.Int64
}

func (s *gatedGhostSource) GetAccessCredential(ctx context.Context, clusterID string) (*controlv1.GetAccessCredentialResponse, error) {
	if clusterID == s.ghost {
		s.entered.Add(1)
		<-s.gate
	}
	return s.ghostAwareSource.GetAccessCredential(ctx, clusterID)
}

// At a full cache, concurrent requests for one new key share one registry
// read: a fan-out of probes costs the registry one read, not one each.
func TestAccessCredentialCache_ConcurrentProbesShareOneRegistryRead(t *testing.T) {
	one := accessCacheCredential("rc-one", 1, time.Now().Add(time.Hour))
	fake := newAccessCacheFakeSource(one)
	stream := newAccessCacheFakeStream()
	fake.streams <- stream
	source := &gatedGhostSource{
		ghostAwareSource: &ghostAwareSource{AccessCredentialSource: fake, ghost: "rc-ghost"},
		gate:             make(chan struct{}),
	}
	cache := newTestAccessCache(t, source, 1, nil)
	resolved := resolveAccessCredentialAsync(cache, "rc-one")
	_ = receiveWatchRequest(t, fake.watchRequests)
	stream.send(accessCacheUpsert("uid-one", "41", one))
	if result := receiveResolveResult(t, resolved); result.err != nil {
		t.Fatal(result.err)
	}

	const probes = 10
	results := make(chan error, probes)
	for range probes {
		go func() {
			_, err := cache.Resolve(context.Background(), "rc-ghost")
			results <- err
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for source.entered.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no registry read began")
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // the other probes reach the read in flight
	close(source.gate)
	for range probes {
		if err := <-results; !errors.Is(err, ErrClusterNotRegistered) {
			t.Fatalf("probe = %v, want not registered", err)
		}
	}
	if n := source.entered.Load(); n != 1 {
		t.Fatalf("registry reads = %d, want one shared read", n)
	}
	if !cache.HasCurrent("rc-one") {
		t.Fatal("a probe evicted the resident cluster")
	}
}

// A credential for a key proves its registration: an earlier not-registered
// answer (a probe just before the cluster enrolled) is forgotten, so the key
// does not read as unregistered once its entry leaves the cache.
func TestAccessCredentialCache_ACredentialForgetsANotRegisteredAnswer(t *testing.T) {
	one := accessCacheCredential("rc-one", 1, time.Now().Add(time.Hour))
	fake := newAccessCacheFakeSource(one)
	stream := newAccessCacheFakeStream()
	fake.streams <- stream
	cache := newTestAccessCache(t, fake, 4, nil)
	resolved := resolveAccessCredentialAsync(cache, "rc-one")
	_ = receiveWatchRequest(t, fake.watchRequests)
	cache.mu.Lock()
	cache.rememberNotRegisteredLocked("rc-one", time.Now()) // a concurrent probe's answer
	cache.mu.Unlock()
	stream.send(accessCacheUpsert("uid-one", "41", one))
	if result := receiveResolveResult(t, resolved); result.err != nil {
		t.Fatal(result.err)
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if err := cache.notRegisteredErrorLocked("rc-one", time.Now()); err != nil {
		t.Fatalf("after its credential arrived the key still reads %v", err)
	}
}

// Only a NotFound that names the registration object means "not registered": a
// NotFound for the resource type (the CRD not served for a moment) names
// nothing and stays a plain error.
func TestRegistrationObjectMissing_OnlyForTheObject(t *testing.T) {
	resource := schema.GroupResource{Group: "scout.vortilis.com", Resource: "remoteclusterregistrations"}
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "the object", err: apierrors.NewNotFound(resource, "rc-ghost"), want: true},
		{name: "the object, wrapped", err: fmt.Errorf("get: %w", apierrors.NewNotFound(resource, "rc-ghost")), want: true},
		{name: "another object", err: apierrors.NewNotFound(resource, "rc-other"), want: false},
		{name: "the resource type", err: apierrors.NewNotFound(schema.GroupResource{}, ""), want: false},
		{name: "the resource type, no details", err: &apierrors.StatusError{ErrStatus: metav1.Status{
			Status: metav1.StatusFailure, Code: 404, Reason: metav1.StatusReasonNotFound,
			Message: "the server could not find the requested resource",
		}}, want: false},
		{name: "another error", err: errors.New("boom"), want: false},
		{name: "no error", err: nil, want: false},
	} {
		if got := registrationObjectMissing(tc.err, "rc-ghost"); got != tc.want {
			t.Errorf("%s: registrationObjectMissing = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The memory of not-registered keys expires after the hold and is bounded by
// the capacity.
func TestAccessCredentialCache_NotRegisteredMemoryExpiresAndIsBounded(t *testing.T) {
	cache := newTestAccessCache(t, &ghostAwareSource{AccessCredentialSource: newAccessCacheFakeSource(nil)}, 2, nil)
	now := time.Now()
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.rememberNotRegisteredLocked("rc-old", now.Add(-notRegisteredHold-time.Second))
	if err := cache.notRegisteredErrorLocked("rc-old", now); err != nil {
		t.Fatalf("an expired answer = %v, want forgotten", err)
	}
	if _, kept := cache.notRegistered["rc-old"]; kept {
		t.Fatal("an expired answer is kept")
	}
	for _, key := range []string{"rc-a", "rc-b", "rc-c"} {
		cache.rememberNotRegisteredLocked(key, now)
	}
	if n := len(cache.notRegistered); n != 2 {
		t.Fatalf("remembered = %d, want the capacity 2", n)
	}
	if err := cache.notRegisteredErrorLocked("rc-c", now); !errors.Is(err, ErrClusterNotRegistered) {
		t.Fatalf("the newest answer = %v, want remembered", err)
	}
}
