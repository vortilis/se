// access_service_test.go verifies access credential reads, watches, resume
// cursors, and reconciliation fences.
package registry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

type accessStoreStub struct {
	credential           AccessCredential
	snapshot             AccessCredentialSnapshot
	snapshots            []AccessCredentialSnapshot
	snapshotIndex        int
	snapshotCalls        int
	snapshotMu           sync.Mutex
	watcher              watch.Interface
	registrationWatcher  watch.Interface
	watchErr             error
	registrationWatchErr error
	snapshotErr          error
	decodeErr            error
	getErr               error
}

func (s *accessStoreStub) PublishAccessCredential(context.Context, AgentPrincipal, AccessCredentialInput) (AccessCredential, error) {
	return AccessCredential{}, nil
}
func (s *accessStoreStub) GetAccessCredential(context.Context, string) (AccessCredential, error) {
	if s.getErr != nil {
		return AccessCredential{}, s.getErr
	}
	return s.credential, nil
}
func (s *accessStoreStub) SnapshotAccessCredential(context.Context, string) (AccessCredentialSnapshot, error) {
	s.snapshotMu.Lock()
	defer s.snapshotMu.Unlock()
	s.snapshotCalls++
	if s.snapshotIndex < len(s.snapshots) {
		snapshot := s.snapshots[s.snapshotIndex]
		s.snapshotIndex++
		return snapshot, nil
	}
	return s.snapshot, s.snapshotErr
}
func (s *accessStoreStub) WatchAccessCredential(context.Context, string, string) (watch.Interface, error) {
	return s.watcher, s.watchErr
}
func (s *accessStoreStub) WatchAccessCredentialRegistration(context.Context, string, string) (watch.Interface, error) {
	return s.registrationWatcher, s.registrationWatchErr
}
func (s *accessStoreStub) DecodeAccessCredential(_ context.Context, object runtime.Object, _ watch.EventType, _ string) (AccessCredential, error) {
	if s.decodeErr != nil {
		return AccessCredential{}, s.decodeErr
	}
	credential, err := decodeAccessCredentialSecret(object.(*corev1.Secret))
	credential.RouteHost = "route.test.internal"
	return credential, err
}

func TestService_GetAccessCredentialUsesSeparatePrivateProjection(t *testing.T) {
	credential := accessServiceTestCredential(AccessCredentialStateCurrent, 4)
	service := newTestRegistryServiceWithOptions(t, &scriptedStore{}, WithAccessCredentialStore(&accessStoreStub{credential: credential}))
	response, err := service.GetAccessCredential(context.Background(), &controlv1.GetAccessCredentialRequest{ClusterId: credential.ClusterID})
	if err != nil {
		t.Fatal(err)
	}
	if response.GetCredential().GetBearerToken() != credential.BearerToken || response.GetCredential().GetAccessRevision() != 4 || response.GetCredential().GetRouteHost() != credential.RouteHost {
		t.Fatalf("private access projection = %#v", response.GetCredential())
	}
	registration := testRegistration(credential.ClusterID, "10")
	registration.AccessCredentialSecretName = "rcx-" + credential.ClusterID
	projected := registrationToProto(registration)
	if projected.GetCredentialSecretName() == registration.AccessCredentialSecretName || projected.GetAgentCredentialSecretName() == registration.AccessCredentialSecretName {
		t.Fatalf("registration projection exposed access Secret ref: %#v", projected)
	}
}

// A missing registration answers NotFound with the reason Scout's access cache
// keeps (CLUSTER_NOT_REGISTERED); the cache turns it back into the sentinel.
func TestService_UnregisteredClusterCarriesItsReason(t *testing.T) {
	missing := fmt.Errorf("%w: %w", ErrClusterNotRegistered,
		apierrors.NewNotFound(schema.GroupResource{Resource: "remoteclusterregistrations"}, "rc-ghost"))
	service := newTestRegistryServiceWithOptions(t, &scriptedStore{}, WithAccessCredentialStore(&accessStoreStub{getErr: missing}))
	_, err := service.GetAccessCredential(context.Background(), &controlv1.GetAccessCredentialRequest{ClusterId: "rc-ghost"})
	if status.Code(err) != codes.NotFound || tunnelwire.ReasonOf(err) != tunnelwire.ReasonClusterNotRegistered {
		t.Fatalf("missing registration = %v (reason %q), want NotFound with CLUSTER_NOT_REGISTERED", err, tunnelwire.ReasonOf(err))
	}
	if got := registryReadError("initial access credential read", err); !errors.Is(got, ErrClusterNotRegistered) {
		t.Fatalf("the access cache's reading = %v, want ErrClusterNotRegistered", got)
	}

	pending := apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, "rcx-rc-pending")
	service = newTestRegistryServiceWithOptions(t, &scriptedStore{}, WithAccessCredentialStore(&accessStoreStub{getErr: pending}))
	_, err = service.GetAccessCredential(context.Background(), &controlv1.GetAccessCredentialRequest{ClusterId: "rc-pending"})
	if status.Code(err) != codes.NotFound || tunnelwire.ReasonOf(err) != "" {
		t.Fatalf("registered without a credential = %v, want a plain NotFound", err)
	}
	if got := registryReadError("initial access credential read", err); errors.Is(got, ErrClusterNotRegistered) {
		t.Fatalf("a plain NotFound read as not registered: %v", got)
	}
}

func TestService_WatchAccessCredentialDeliversTombstoneThenTerminalDelete(t *testing.T) {
	current := accessServiceTestCredential(AccessCredentialStateCurrent, 4)
	current.ResourceVersion = "10"
	watcher := watch.NewRaceFreeFake()
	registrationWatcher := watch.NewRaceFreeFake()
	store := &accessStoreStub{
		snapshot:            AccessCredentialSnapshot{Credential: current, Present: true, ResourceVersion: "10", RegistrationUID: "registration-r1"},
		watcher:             watcher,
		registrationWatcher: registrationWatcher,
	}
	service := newTestRegistryServiceWithOptions(t, &scriptedStore{}, WithAccessCredentialStore(store))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream := newAccessWatchTestStream(ctx)
	done := make(chan error, 1)
	go func() {
		done <- service.WatchAccessCredential(&controlv1.WatchAccessCredentialRequest{ClusterId: current.ClusterID}, stream)
	}()
	initial := stream.next(t)
	if initial.GetType() != controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_UPSERTED || initial.GetCredential().GetBearerToken() == "" || initial.GetRegistrationUid() != "registration-r1" {
		t.Fatalf("initial access event = %#v", initial)
	}
	tombstone := accessServiceTestCredential(AccessCredentialStateTombstone, 5)
	tombstone.ResourceVersion = "11"
	tombstoneSecret := accessServiceTestSecret(tombstone)
	watcher.Modify(tombstoneSecret)
	invalidated := stream.next(t)
	if invalidated.GetType() != controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_TOMBSTONE || invalidated.GetCredential().GetBearerToken() != "" || invalidated.GetAccessRevision() != 5 {
		t.Fatalf("tombstone event = %#v", invalidated)
	}
	registrationWatcher.Delete(&unstructured.Unstructured{Object: map[string]any{
		"apiVersion": APIVersion, "kind": Kind,
		"metadata": map[string]any{"name": current.ClusterID, "resourceVersion": "22", "uid": "registration-r1"},
	}})
	deleted := stream.next(t)
	if deleted.GetType() != controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_DELETED || deleted.GetClusterId() != current.ClusterID || deleted.GetResourceVersion() != "11" {
		t.Fatalf("terminal deletion event = %#v", deleted)
	}
	if err := <-done; err != nil {
		t.Fatalf("WatchAccessCredential() = %v", err)
	}
}

// A watch revision that keeps expiring (410 Gone) is re-read once per retry
// delay: re-listing and re-watching at once would, on an idle hub, spin every
// agent's stream until the gateway's API rate limit held it.
func TestService_AccessCredentialExpiredWatchWaitsBeforeReReading(t *testing.T) {
	current := accessServiceTestCredential(AccessCredentialStateCurrent, 4)
	current.ResourceVersion = "10"
	store := &accessStoreStub{
		snapshot:             AccessCredentialSnapshot{Credential: current, Present: true, ResourceVersion: "10", RegistrationUID: "registration-r1"},
		watcher:              watch.NewRaceFreeFake(),
		registrationWatchErr: apierrors.NewGone("too old resource version: 5 (900)"),
	}
	live, err := NewLiveRegistry(10, 2)
	if err != nil {
		t.Fatal(err)
	}
	logger, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelError, Format: "text", Output: os.DevNull})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	const retryDelay = 50 * time.Millisecond
	service, err := NewService(&scriptedStore{}, live, retryDelay, 16, 1024*1024, logger, WithAccessCredentialStore(store))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	stream := newAccessWatchTestStream(ctx)
	done := make(chan error, 1)
	drained := make(chan struct{})
	go func() { // drain until the stream ends: notify is buffered, a loop would fill it
		defer close(drained)
		for {
			select {
			case <-stream.notify:
			case err := <-done:
				done <- err
				return
			}
		}
	}()
	started := time.Now()
	go func() {
		done <- service.WatchAccessCredential(&controlv1.WatchAccessCredentialRequest{ClusterId: current.ClusterID}, stream)
	}()
	time.Sleep(400 * time.Millisecond)
	store.snapshotMu.Lock()
	calls := store.snapshotCalls
	store.snapshotMu.Unlock()
	elapsed := time.Since(started)
	cancel()
	<-drained
	if err := <-done; err != nil {
		t.Fatalf("WatchAccessCredential() = %v", err)
	}
	// The first snapshot, then at most one per base retry delay (fewer: it
	// doubles while the watch keeps expiring).
	if limit := 2 + int(elapsed/retryDelay); calls < 2 || calls > limit {
		t.Fatalf("snapshots in %s = %d, want 2..%d (at most one per %s)", elapsed, calls, limit, retryDelay)
	}
}

func TestExpiredWatchRetryDelay_DoublesUpToTheCeiling(t *testing.T) {
	for _, tc := range []struct {
		base   time.Duration
		inARow int
		want   time.Duration
	}{
		{time.Second, 1, time.Second},
		{time.Second, 2, 2 * time.Second},
		{time.Second, 3, 4 * time.Second},
		{time.Second, 5, 16 * time.Second},
		{time.Second, 6, accessWatchMaxExpiredDelay},
		{time.Second, 100, accessWatchMaxExpiredDelay},
		{time.Minute, 1, accessWatchMaxExpiredDelay}, // a base above the ceiling is capped too
	} {
		if got := expiredWatchRetryDelay(tc.base, tc.inARow); got != tc.want {
			t.Errorf("expiredWatchRetryDelay(%s, %d) = %s, want %s", tc.base, tc.inARow, got, tc.want)
		}
	}
}

func TestService_AccessSecretDeletionWithLiveRegistrationIsNonTerminalResync(t *testing.T) {
	current := accessServiceTestCredential(AccessCredentialStateCurrent, 4)
	current.ResourceVersion = "10"
	missing := accessServiceTestCredential(AccessCredentialStateTombstone, 0)
	missing.ResourceVersion = "12"
	watcher := watch.NewRaceFreeFake()
	registrationWatcher := watch.NewRaceFreeFake()
	store := &accessStoreStub{
		snapshots: []AccessCredentialSnapshot{
			{Credential: current, Present: true, ResourceVersion: "10", RegistrationUID: "registration-r1"},
			{Credential: missing, ResourceVersion: "12", RegistrationUID: "registration-r1"},
		},
		watcher: watcher, registrationWatcher: registrationWatcher,
	}
	service := newTestRegistryServiceWithOptions(t, &scriptedStore{}, WithAccessCredentialStore(store))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream := newAccessWatchTestStream(ctx)
	done := make(chan error, 1)
	go func() {
		done <- service.WatchAccessCredential(&controlv1.WatchAccessCredentialRequest{ClusterId: current.ClusterID}, stream)
	}()
	_ = stream.next(t)
	watcher.Delete(accessServiceTestSecret(current))
	cleared := stream.next(t)
	if cleared.GetType() != controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_TOMBSTONE || !cleared.GetResync() || cleared.GetAccessRevision() != 0 || cleared.GetResourceVersion() != "12" || cleared.GetRegistrationUid() != "registration-r1" {
		t.Fatalf("Secret deletion resync = %#v", cleared)
	}
	registrationWatcher.Delete(&unstructured.Unstructured{Object: map[string]any{
		"apiVersion": APIVersion, "kind": Kind,
		"metadata": map[string]any{"name": current.ClusterID, "resourceVersion": "23", "uid": "registration-r1"},
	}})
	if terminal := stream.next(t); terminal.GetType() != controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_DELETED {
		t.Fatalf("registration deletion = %#v", terminal)
	}
	if err := <-done; err != nil {
		t.Fatalf("WatchAccessCredential() = %v", err)
	}
}

func TestService_AccessCredentialSnapshotDistinguishesEmptyInitialFromAbsentResync(t *testing.T) {
	missing := accessServiceTestCredential(AccessCredentialStateTombstone, 0)
	store := &accessStoreStub{snapshot: AccessCredentialSnapshot{Credential: missing, ResourceVersion: "15", RegistrationUID: "registration-r1"}}
	service := newTestRegistryServiceWithOptions(t, &scriptedStore{}, WithAccessCredentialStore(store))
	stream := newAccessWatchTestStream(context.Background())

	checkpoint, terminal, err := service.sendAccessCredentialSnapshot(context.Background(), missing.ClusterID, stream, false, accessCredentialWatchCheckpoint{})
	if err != nil || terminal || checkpoint.resourceVersion != "15" {
		t.Fatalf("initial empty snapshot = checkpoint %#v, terminal %v, err %v", checkpoint, terminal, err)
	}
	stream.mu.Lock()
	initialCount := len(stream.messages)
	stream.mu.Unlock()
	if initialCount != 0 {
		t.Fatalf("initial empty snapshot emitted %d events", initialCount)
	}

	checkpoint, terminal, err = service.sendAccessCredentialSnapshot(context.Background(), missing.ClusterID, stream, true, checkpoint)
	if err != nil || terminal || checkpoint.resourceVersion != "15" {
		t.Fatalf("absent resync = checkpoint %#v, terminal %v, err %v", checkpoint, terminal, err)
	}
	response := stream.next(t)
	if response.GetType() != controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_TOMBSTONE || !response.GetResync() || response.GetAccessRevision() != 0 || response.GetClusterId() != missing.ClusterID || response.GetResourceVersion() != "15" || response.GetRegistrationUid() != "registration-r1" {
		t.Fatalf("absent resync response = %#v", response)
	}
}

func TestService_AccessCredentialResumeAfterRegistrationDeletionIsTerminal(t *testing.T) {
	clusterID := "rc-deleted-access"
	store := &accessStoreStub{snapshotErr: apierrors.NewNotFound(schema.GroupResource{Group: RegistrationGVR.Group, Resource: RegistrationGVR.Resource}, clusterID)}
	service := newTestRegistryServiceWithOptions(t, &scriptedStore{}, WithAccessCredentialStore(store))
	stream := newAccessWatchTestStream(context.Background())

	err := service.WatchAccessCredential(&controlv1.WatchAccessCredentialRequest{ClusterId: clusterID, AfterResourceVersion: "41", AfterRegistrationUid: "registration-r1"}, stream)
	if err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("WatchAccessCredential() = %v", err)
	}
	response := stream.next(t)
	if response.GetType() != controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_DELETED || !response.GetResync() || response.GetClusterId() != clusterID {
		t.Fatalf("terminal deletion response = %#v", response)
	}
}

func TestService_AccessCredentialResumeRequiresCompleteIncarnationCursor(t *testing.T) {
	service := newTestRegistryServiceWithOptions(t, &scriptedStore{}, WithAccessCredentialStore(&accessStoreStub{}))
	for _, request := range []*controlv1.WatchAccessCredentialRequest{
		{ClusterId: "rc-access-test", AfterResourceVersion: "41"},
		{ClusterId: "rc-access-test", AfterRegistrationUid: "registration-r1"},
	} {
		err := service.WatchAccessCredential(request, newAccessWatchTestStream(context.Background()))
		if status.Code(err) != codes.InvalidArgument {
			t.Fatalf("incomplete cursor error = %v", err)
		}
	}
}

func TestService_AccessCredentialResumeAfterRegistrationReplacementIsTerminal(t *testing.T) {
	current := accessServiceTestCredential(AccessCredentialStateCurrent, 1)
	store := &accessStoreStub{snapshot: AccessCredentialSnapshot{
		Credential: current, Present: true, ResourceVersion: "50", RegistrationUID: "registration-r2",
	}}
	service := newTestRegistryServiceWithOptions(t, &scriptedStore{}, WithAccessCredentialStore(store))
	stream := newAccessWatchTestStream(context.Background())

	err := service.WatchAccessCredential(&controlv1.WatchAccessCredentialRequest{
		ClusterId: current.ClusterID, AfterResourceVersion: "41", AfterRegistrationUid: "registration-r1",
	}, stream)
	if err != nil {
		t.Fatalf("WatchAccessCredential() = %v", err)
	}
	response := stream.next(t)
	if response.GetType() != controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_DELETED || !response.GetResync() || response.GetResourceVersion() != "41" || response.GetRegistrationUid() != "registration-r1" {
		t.Fatalf("replacement terminal response = %#v", response)
	}
}

func TestService_AccessCredentialResumeResendsUnchangedCurrentSnapshot(t *testing.T) {
	current := accessServiceTestCredential(AccessCredentialStateCurrent, 7)
	store := &accessStoreStub{snapshot: AccessCredentialSnapshot{
		Credential: current, Present: true, ResourceVersion: "50", RegistrationUID: "registration-r1",
	}}
	service := newTestRegistryServiceWithOptions(t, &scriptedStore{}, WithAccessCredentialStore(store))
	stream := newAccessWatchTestStream(context.Background())

	checkpoint, terminal, err := service.startAccessCredentialWatch(context.Background(), &controlv1.WatchAccessCredentialRequest{
		ClusterId: current.ClusterID, AfterResourceVersion: "41", AfterRegistrationUid: "registration-r1",
	}, stream)
	if err != nil || terminal || checkpoint.resourceVersion != "50" || checkpoint.registrationUID != "registration-r1" {
		t.Fatalf("resume snapshot = checkpoint %#v, terminal %v, err %v", checkpoint, terminal, err)
	}
	response := stream.next(t)
	if response.GetType() != controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_UPSERTED || !response.GetResync() || response.GetResourceVersion() != "50" || response.GetRegistrationUid() != "registration-r1" || response.GetCredential().GetAccessRevision() != 7 {
		t.Fatalf("resume response = %#v", response)
	}
}

func TestService_AccessCredentialSecretDeletionAfterRegistrationReplacementIsTerminal(t *testing.T) {
	current := accessServiceTestCredential(AccessCredentialStateCurrent, 7)
	current.ResourceVersion = "100"
	store := &accessStoreStub{snapshot: AccessCredentialSnapshot{
		Credential: accessServiceTestCredential(AccessCredentialStateCurrent, 1), Present: true,
		ResourceVersion: "110", RegistrationUID: "registration-r2",
	}}
	service := newTestRegistryServiceWithOptions(t, &scriptedStore{}, WithAccessCredentialStore(store))
	stream := newAccessWatchTestStream(context.Background())
	expected := accessCredentialWatchCheckpoint{resourceVersion: "100", registrationUID: "registration-r1"}

	checkpoint, terminal, err := service.handleAccessCredentialWatchEvent(
		context.Background(), current.ClusterID, expected,
		watch.Event{Type: watch.Deleted, Object: accessServiceTestSecret(current)}, stream,
	)
	if err != nil || !terminal || checkpoint != expected {
		t.Fatalf("Secret deletion replacement = checkpoint %#v, terminal %v, err %v", checkpoint, terminal, err)
	}
	response := stream.next(t)
	if response.GetType() != controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_DELETED || !response.GetResync() || response.GetResourceVersion() != "100" || response.GetRegistrationUid() != "registration-r1" {
		t.Fatalf("Secret deletion replacement response = %#v", response)
	}
}

func TestService_AccessCredentialCompactionResyncAfterRegistrationReplacementIsTerminal(t *testing.T) {
	current := accessServiceTestCredential(AccessCredentialStateCurrent, 1)
	store := &accessStoreStub{snapshot: AccessCredentialSnapshot{
		Credential: current, Present: true, ResourceVersion: "110", RegistrationUID: "registration-r2",
	}}
	service := newTestRegistryServiceWithOptions(t, &scriptedStore{}, WithAccessCredentialStore(store))
	stream := newAccessWatchTestStream(context.Background())
	expected := accessCredentialWatchCheckpoint{resourceVersion: "100", registrationUID: "registration-r1"}

	checkpoint, terminal, err := service.sendAccessCredentialSnapshot(context.Background(), current.ClusterID, stream, true, expected)
	if err != nil || !terminal || checkpoint != expected {
		t.Fatalf("compaction replacement = checkpoint %#v, terminal %v, err %v", checkpoint, terminal, err)
	}
	response := stream.next(t)
	if response.GetType() != controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_DELETED || !response.GetResync() || response.GetResourceVersion() != "100" || response.GetRegistrationUid() != "registration-r1" {
		t.Fatalf("compaction replacement response = %#v", response)
	}
}

func TestService_AccessCredentialOwnerMismatchDuringResyncIsTerminal(t *testing.T) {
	current := accessServiceTestCredential(AccessCredentialStateCurrent, 1)
	store := &accessStoreStub{
		snapshot: AccessCredentialSnapshot{
			Credential: current, Present: true, ResourceVersion: "110", RegistrationUID: "registration-r2",
		},
		snapshotErr: ErrAccessRegistrationReplaced,
	}
	service := newTestRegistryServiceWithOptions(t, &scriptedStore{}, WithAccessCredentialStore(store))
	stream := newAccessWatchTestStream(context.Background())
	expected := accessCredentialWatchCheckpoint{resourceVersion: "100", registrationUID: "registration-r1"}

	checkpoint, terminal, err := service.sendAccessCredentialSnapshot(context.Background(), current.ClusterID, stream, true, expected)
	if err != nil || !terminal || checkpoint != expected {
		t.Fatalf("owner mismatch resync = checkpoint %#v, terminal %v, err %v", checkpoint, terminal, err)
	}
	response := stream.next(t)
	if response.GetType() != controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_DELETED || response.GetRegistrationUid() != "registration-r1" {
		t.Fatalf("owner mismatch resync response = %#v", response)
	}
}

func TestService_AccessCredentialRegistrationDeletedBetweenResumeAndWatchIsTerminal(t *testing.T) {
	current := accessServiceTestCredential(AccessCredentialStateCurrent, 4)
	current.ResourceVersion = "40"
	clusterID := current.ClusterID
	store := &accessStoreStub{
		snapshot: AccessCredentialSnapshot{Credential: current, Present: true, ResourceVersion: "40", RegistrationUID: "registration-r1"},
		watcher:  watch.NewRaceFreeFake(),
		registrationWatchErr: apierrors.NewNotFound(
			schema.GroupResource{Group: RegistrationGVR.Group, Resource: RegistrationGVR.Resource}, clusterID,
		),
	}
	service := newTestRegistryServiceWithOptions(t, &scriptedStore{}, WithAccessCredentialStore(store))
	stream := newAccessWatchTestStream(context.Background())

	if err := service.WatchAccessCredential(&controlv1.WatchAccessCredentialRequest{ClusterId: clusterID, AfterResourceVersion: "39", AfterRegistrationUid: "registration-r1"}, stream); err != nil {
		t.Fatalf("WatchAccessCredential() = %v", err)
	}
	resync := stream.next(t)
	if resync.GetType() != controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_UPSERTED || !resync.GetResync() || resync.GetResourceVersion() != "40" {
		t.Fatalf("resume snapshot = %#v", resync)
	}
	response := stream.next(t)
	if response.GetType() != controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_DELETED || !response.GetResync() || response.GetClusterId() != clusterID || response.GetResourceVersion() != "40" {
		t.Fatalf("terminal watch-start deletion = %#v", response)
	}
}

func TestAccessRegistrationWatchEventTreatsUIDReplacementAsTerminal(t *testing.T) {
	event := watch.Event{Type: watch.Modified, Object: &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": APIVersion, "kind": Kind,
		"metadata": map[string]any{"name": "rc-access-test", "uid": "registration-r2"},
	}}}
	terminal, err := handleAccessRegistrationWatchEvent("rc-access-test", "registration-r1", event)
	if err != nil || !terminal {
		t.Fatalf("replacement event terminal=%v, err=%v", terminal, err)
	}
}

func TestService_AccessCredentialEventOwnerReplacementIsTerminal(t *testing.T) {
	current := accessServiceTestCredential(AccessCredentialStateCurrent, 4)
	current.ResourceVersion = "51"
	service := newTestRegistryServiceWithOptions(t, &scriptedStore{}, WithAccessCredentialStore(&accessStoreStub{decodeErr: ErrAccessRegistrationReplaced}))
	stream := newAccessWatchTestStream(context.Background())
	expected := accessCredentialWatchCheckpoint{resourceVersion: "50", registrationUID: "registration-r1"}

	checkpoint, terminal, err := service.handleAccessCredentialWatchEvent(
		context.Background(), current.ClusterID, expected,
		watch.Event{Type: watch.Modified, Object: accessServiceTestSecret(current)}, stream,
	)
	if err != nil || !terminal || checkpoint.resourceVersion != "51" || checkpoint.registrationUID != "registration-r1" {
		t.Fatalf("owner replacement = checkpoint %#v, terminal %v, err %v", checkpoint, terminal, err)
	}
	response := stream.next(t)
	if response.GetType() != controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_DELETED || !response.GetResync() || response.GetResourceVersion() != "51" || response.GetRegistrationUid() != "registration-r1" {
		t.Fatalf("owner replacement response = %#v", response)
	}
}

func accessServiceTestCredential(state AccessCredentialState, revision uint64) AccessCredential {
	credential := AccessCredential{
		SchemaVersion: AccessCredentialSchemaVersion, ClusterID: "rc-access-test", State: state,
		AccessRevision: revision, IdentityRevision: 2, LifecycleGeneration: 3,
		AgentCAKeyHash: "ca-key", RouteHost: "route.test.internal",
	}
	if state == AccessCredentialStateCurrent {
		credential.APIHost = "kubernetes.default.svc"
		credential.APIPort = 443
		credential.TLSServerName = "kubernetes.default.svc"
		credential.CABundlePEM = []byte("private-ca")
		credential.BearerToken = "private-token"
		credential.ExpiresAt = time.Now().Add(time.Hour)
		credential.Audience = "kubernetes"
	}
	return credential
}

func accessServiceTestSecret(credential AccessCredential) *corev1.Secret {
	return &corev1.Secret{Data: encodeAccessCredentialData(credential, "test"), ObjectMeta: metav1.ObjectMeta{
		Name: accessCredentialSecretPrefix + credential.ClusterID, ResourceVersion: credential.ResourceVersion,
	}}
}

type accessWatchTestStream struct {
	grpc.ServerStream
	ctx       context.Context
	mu        sync.Mutex
	messages  []*controlv1.WatchAccessCredentialResponse
	nextIndex int
	notify    chan struct{}
}

func newAccessWatchTestStream(ctx context.Context) *accessWatchTestStream {
	return &accessWatchTestStream{ctx: ctx, notify: make(chan struct{}, 8)}
}

func (s *accessWatchTestStream) Context() context.Context     { return s.ctx }
func (s *accessWatchTestStream) SetHeader(metadata.MD) error  { return nil }
func (s *accessWatchTestStream) SendHeader(metadata.MD) error { return nil }
func (s *accessWatchTestStream) SetTrailer(metadata.MD)       {}
func (s *accessWatchTestStream) SendMsg(any) error            { return nil }
func (s *accessWatchTestStream) RecvMsg(any) error            { return io.EOF }
func (s *accessWatchTestStream) Send(response *controlv1.WatchAccessCredentialResponse) error {
	s.mu.Lock()
	s.messages = append(s.messages, response)
	s.mu.Unlock()
	s.notify <- struct{}{}
	return nil
}
func (s *accessWatchTestStream) next(t *testing.T) *controlv1.WatchAccessCredentialResponse {
	t.Helper()
	select {
	case <-s.notify:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for access credential event")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	message := s.messages[s.nextIndex]
	s.nextIndex++
	return message
}
