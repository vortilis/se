// service_test.go verifies initial snapshots, opaque watch continuation, and
// automatic relist after Kubernetes revision expiry.
package registry

import (
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

type lifecycleStoreStub struct {
	clusterID    string
	registration Registration
	err          error
}

func (s *lifecycleStoreStub) RevokeAgentAccess(_ context.Context, clusterID string) (Registration, error) {
	s.clusterID = clusterID
	return s.registration, s.err
}

func TestService_RevokeAgentAccessReturnsDurableEpoch(t *testing.T) {
	store := &scriptedStore{}
	lifecycle := &lifecycleStoreStub{registration: Registration{
		ClusterID: "rc-target", Phase: RegistrationPhaseRevoked, IdentityRevision: 3, LifecycleGeneration: 7,
	}}
	service := newTestRegistryServiceWithOptions(t, store, WithAgentLifecycleStore(lifecycle))
	response, err := service.RevokeAgentAccess(context.Background(), &controlv1.RevokeAgentAccessRequest{ClusterId: "rc-target"})
	if err != nil {
		t.Fatal(err)
	}
	if lifecycle.clusterID != "rc-target" || response.GetPhase() != controlv1.RemoteClusterRegistrationPhase_REMOTE_CLUSTER_REGISTRATION_PHASE_REVOKED || response.GetIdentityRevision() != 3 || response.GetLifecycleGeneration() != 7 {
		t.Fatalf("revoke response = %#v, forwarded cluster = %q", response, lifecycle.clusterID)
	}
}

func TestService_WatchRegistrationsInitialSnapshotThenChange(t *testing.T) {
	registration := testRegistration("rc-initial", "10")
	watcher := watch.NewRaceFreeFake()
	store := &scriptedStore{
		snapshots: []Snapshot{{Registrations: []Registration{registration}, ResourceVersion: "10"}},
		watches:   []watchResult{{watcher: watcher}},
	}
	service := newTestRegistryService(t, store)
	ctx, cancel := context.WithCancel(context.Background())
	stream := newWatchTestStream(ctx)
	done := make(chan error, 1)
	go func() {
		done <- service.WatchRegistrations(&controlv1.WatchRegistrationsRequest{}, stream)
	}()

	first := stream.next(t)
	if first.GetSnapshot() == nil || first.GetSnapshot().GetResync() || !first.GetSnapshot().GetComplete() || first.GetResourceVersion() != "10" {
		t.Fatalf("initial event = %#v", first)
	}
	watcher.Add(testRegistrationObject(t, "rc-added", "11"))
	second := stream.next(t)
	if second.GetChange() == nil || second.GetChange().GetType() != controlv1.RegistrationChangeType_REGISTRATION_CHANGE_TYPE_ADDED || second.GetResourceVersion() != "11" {
		t.Fatalf("change event = %#v", second)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("WatchRegistrations() = %v", err)
	}
}

func TestService_WatchRegistrationsExpiredRevisionRelists(t *testing.T) {
	registration := testRegistration("rc-resynced", "20")
	watcher := watch.NewRaceFreeFake()
	store := &scriptedStore{
		snapshots: []Snapshot{{Registrations: []Registration{registration}, ResourceVersion: "20"}},
		watches: []watchResult{
			{err: apierrors.NewResourceExpired("old revision")},
			{watcher: watcher},
		},
	}
	service := newTestRegistryService(t, store)
	ctx, cancel := context.WithCancel(context.Background())
	stream := newWatchTestStream(ctx)
	done := make(chan error, 1)
	go func() {
		done <- service.WatchRegistrations(&controlv1.WatchRegistrationsRequest{AfterResourceVersion: "1"}, stream)
	}()

	event := stream.next(t)
	if event.GetSnapshot() == nil || !event.GetSnapshot().GetResync() || !event.GetSnapshot().GetComplete() || event.GetResourceVersion() != "20" {
		t.Fatalf("resync event = %#v", event)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("WatchRegistrations() = %v", err)
	}
}

func TestService_WatchRegistrationsSendsPagedAtomicSnapshot(t *testing.T) {
	watcher := watch.NewRaceFreeFake()
	store := &scriptedStore{
		snapshots: []Snapshot{
			{Registrations: []Registration{testRegistration("rc-first", "10")}, ResourceVersion: "10", ContinueToken: "next"},
			{Registrations: []Registration{testRegistration("rc-second", "10")}, ResourceVersion: "10"},
		},
		watches: []watchResult{{watcher: watcher}},
	}
	service := newTestRegistryService(t, store)
	ctx, cancel := context.WithCancel(context.Background())
	stream := newWatchTestStream(ctx)
	done := make(chan error, 1)
	go func() { done <- service.WatchRegistrations(&controlv1.WatchRegistrationsRequest{}, stream) }()

	first := stream.next(t).GetSnapshot()
	second := stream.next(t).GetSnapshot()
	if first == nil || first.GetChunkIndex() != 0 || first.GetComplete() || len(first.GetRegistrations()) != 1 {
		t.Fatalf("first snapshot chunk = %#v", first)
	}
	if second == nil || second.GetChunkIndex() != 1 || !second.GetComplete() || len(second.GetRegistrations()) != 1 {
		t.Fatalf("second snapshot chunk = %#v", second)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("WatchRegistrations() = %v", err)
	}
}

func TestService_WatchRegistrationsChunksByActualMessageSize(t *testing.T) {
	firstRegistration := testRegistration("rc-first", "10")
	firstRegistration.DisplayName = strings.Repeat("界", 80)
	secondRegistration := testRegistration("rc-second", "10")
	secondRegistration.DisplayName = strings.Repeat("界", 80)
	first := registrationToProto(firstRegistration)
	second := registrationToProto(secondRegistration)
	maxMessage := max(
		proto.Size(snapshotResponse([]*controlv1.RemoteClusterRegistration{first}, "10", false, 0, true)),
		proto.Size(snapshotResponse([]*controlv1.RemoteClusterRegistration{second}, "10", false, 1, true)),
	)
	if proto.Size(snapshotResponse([]*controlv1.RemoteClusterRegistration{first, second}, "10", false, 0, true)) <= maxMessage {
		t.Fatal("test setup did not exceed the single-message limit")
	}

	watcher := watch.NewRaceFreeFake()
	store := &scriptedStore{
		snapshots: []Snapshot{{Registrations: []Registration{firstRegistration, secondRegistration}, ResourceVersion: "10"}},
		watches:   []watchResult{{watcher: watcher}},
	}
	service := newTestRegistryServiceWithLimits(t, store, 16, maxMessage)
	ctx, cancel := context.WithCancel(context.Background())
	stream := newWatchTestStream(ctx)
	done := make(chan error, 1)
	go func() { done <- service.WatchRegistrations(&controlv1.WatchRegistrationsRequest{}, stream) }()

	firstChunk := stream.next(t).GetSnapshot()
	secondChunk := stream.next(t).GetSnapshot()
	if firstChunk == nil || firstChunk.GetChunkIndex() != 0 || firstChunk.GetComplete() || len(firstChunk.GetRegistrations()) != 1 {
		t.Fatalf("first size-bounded chunk = %#v", firstChunk)
	}
	if secondChunk == nil || secondChunk.GetChunkIndex() != 1 || !secondChunk.GetComplete() || len(secondChunk.GetRegistrations()) != 1 {
		t.Fatalf("second size-bounded chunk = %#v", secondChunk)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("WatchRegistrations() = %v", err)
	}
}

func TestService_WatchRegistrationsRejectsOversizedSingleRecord(t *testing.T) {
	registration := testRegistration("rc-too-large", "10")
	registration.DisplayName = strings.Repeat("界", 80)
	encoded := registrationToProto(registration)
	maxMessage := proto.Size(snapshotResponse([]*controlv1.RemoteClusterRegistration{encoded}, "10", false, 0, true)) - 1
	service := newTestRegistryServiceWithLimits(t, &scriptedStore{
		snapshots: []Snapshot{{Registrations: []Registration{registration}, ResourceVersion: "10"}},
	}, 16, maxMessage)
	stream := newWatchTestStream(context.Background())

	_, err := service.sendSnapshot(context.Background(), stream, false)
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("sendSnapshot() status = %s, want %s", status.Code(err), codes.ResourceExhausted)
	}
	if len(stream.messages) != 0 {
		t.Fatalf("oversized snapshot sent %d messages", len(stream.messages))
	}
}

func TestService_WatchRegistrationsReconnectsClosedWatch(t *testing.T) {
	closed := watch.NewRaceFreeFake()
	closed.Stop()
	reconnected := watch.NewRaceFreeFake()
	reconnected.Add(testRegistrationObject(t, "rc-reconnected", "11"))
	store := &scriptedStore{
		snapshots: []Snapshot{{ResourceVersion: "10"}},
		watches:   []watchResult{{watcher: closed}, {watcher: reconnected}},
	}
	service := newTestRegistryService(t, store)
	ctx, cancel := context.WithCancel(context.Background())
	stream := newWatchTestStream(ctx)
	done := make(chan error, 1)
	go func() { done <- service.WatchRegistrations(&controlv1.WatchRegistrationsRequest{}, stream) }()

	_ = stream.next(t)
	change := stream.next(t).GetChange()
	if change == nil || change.GetRegistration().GetClusterId() != "rc-reconnected" {
		t.Fatalf("reconnected change = %#v", change)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("WatchRegistrations() = %v", err)
	}
}

// The API server closes a watch every few minutes. The next one starts from the
// last event or bookmark: from the first snapshot it would repeat what is over,
// and a removed cluster would show up again for a moment.
func TestService_WatchRegistrationsResumesWhereTheClosedWatchEnded(t *testing.T) {
	first := watch.NewRaceFreeFake()
	first.Modify(testRegistrationObject(t, "rc-first", "11"))
	first.Action(watch.Bookmark, testRegistrationObject(t, "rc-first", "500"))
	first.Stop()
	second := watch.NewRaceFreeFake()
	second.Modify(testRegistrationObject(t, "rc-second", "501"))
	store := &scriptedStore{
		snapshots: []Snapshot{{ResourceVersion: "10"}},
		watches:   []watchResult{{watcher: first}, {watcher: second}},
	}
	service := newTestRegistryService(t, store)
	ctx, cancel := context.WithCancel(context.Background())
	stream := newWatchTestStream(ctx)
	done := make(chan error, 1)
	go func() { done <- service.WatchRegistrations(&controlv1.WatchRegistrationsRequest{}, stream) }()

	_ = stream.next(t)
	for _, want := range []string{"rc-first", "rc-second"} {
		if change := stream.next(t).GetChange(); change.GetRegistration().GetClusterId() != want {
			t.Fatalf("change = %#v, want %s", change, want)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("WatchRegistrations() = %v", err)
	}
	if want := []string{"10", "500"}; !slices.Equal(store.watchedFrom, want) {
		t.Fatalf("watches started from %v, want %v", store.watchedFrom, want)
	}
}

func TestService_WatchRegistrationsRelistsOnExpiredEvent(t *testing.T) {
	expired := watch.NewRaceFreeFake()
	expired.Error(&metav1.Status{Status: metav1.StatusFailure, Reason: metav1.StatusReasonExpired, Code: 410})
	resumed := watch.NewRaceFreeFake()
	store := &scriptedStore{
		snapshots: []Snapshot{{Registrations: []Registration{testRegistration("rc-resynced", "20")}, ResourceVersion: "20"}},
		watches:   []watchResult{{watcher: expired}, {watcher: resumed}},
	}
	service := newTestRegistryService(t, store)
	ctx, cancel := context.WithCancel(context.Background())
	stream := newWatchTestStream(ctx)
	done := make(chan error, 1)
	go func() {
		done <- service.WatchRegistrations(&controlv1.WatchRegistrationsRequest{AfterResourceVersion: "10"}, stream)
	}()

	event := stream.next(t)
	if event.GetSnapshot() == nil || !event.GetSnapshot().GetResync() || !event.GetSnapshot().GetComplete() {
		t.Fatalf("expired-event resync = %#v", event)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("WatchRegistrations() = %v", err)
	}
}

func TestService_ListRegistrationsPagesAndBounds(t *testing.T) {
	store := &scriptedStore{snapshots: []Snapshot{{ResourceVersion: "10", ContinueToken: "next"}}}
	service := newTestRegistryService(t, store)
	response, err := service.ListRegistrations(context.Background(), &controlv1.ListRegistrationsRequest{PageSize: 2, ContinueToken: "start"})
	if err != nil || response.GetContinueToken() != "next" {
		t.Fatalf("ListRegistrations() = %#v, %v", response, err)
	}
	if len(store.listOptions) != 1 || store.listOptions[0] != (ListOptions{PageSize: 2, ContinueToken: "start"}) {
		t.Fatalf("store list options = %#v", store.listOptions)
	}
	if _, err := service.ListRegistrations(context.Background(), &controlv1.ListRegistrationsRequest{PageSize: 17}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("oversized page status = %s", status.Code(err))
	}
}

func TestService_ListRegistrationsRejectsOversizedSingleRecord(t *testing.T) {
	registration := testRegistration("rc-too-large", "10")
	registration.DisplayName = strings.Repeat("界", 80)
	response := snapshotToProto(Snapshot{Registrations: []Registration{registration}, ResourceVersion: "10"})
	service := newTestRegistryServiceWithLimits(t, &scriptedStore{
		snapshots: []Snapshot{{Registrations: []Registration{registration}, ResourceVersion: "10"}},
	}, 16, proto.Size(response)-1)

	_, err := service.ListRegistrations(context.Background(), &controlv1.ListRegistrationsRequest{PageSize: 1})
	if status.Code(err) != codes.ResourceExhausted || !strings.Contains(err.Error(), "single registry registration") {
		t.Fatalf("ListRegistrations() error = %v", err)
	}
}

func TestRegistrationProto_CurrentCRDMaximumFitsDefaultEnvelope(t *testing.T) {
	registration := testRegistration(strings.Repeat("a", 63), strings.Repeat("9", 20))
	registration.DisplayName = strings.Repeat("😀", 253)
	registration.RouteHost = strings.Repeat("a", 253)
	registration.Identity.InstallationIDHash = strings.Repeat("a", 52)
	registration.Identity.ClusterFingerprint = strings.Repeat("😀", 512)
	registration.CredentialSecretName = strings.Repeat("a", 63)
	registration.Visibility.Groups = make([]string, 64)
	for index := range registration.Visibility.Groups {
		registration.Visibility.Groups[index] = fmt.Sprintf("%02d", index) + strings.Repeat("😀", 251)
	}
	registration.Metadata.Attributes = make(map[string]string, 32)
	for index := 0; index < 32; index++ {
		key := fmt.Sprintf("%02d", index) + strings.Repeat("😀", 251)
		registration.Metadata.Attributes[key] = strings.Repeat("😀", 512)
	}

	encoded := registrationToProto(registration)
	const perRecordEnvelope = 256 * 1024
	if size := proto.Size(encoded); size > perRecordEnvelope {
		t.Fatalf("maximal CRD registration size = %d, exceeds %d-byte envelope", size, perRecordEnvelope)
	}
	registrations := make([]*controlv1.RemoteClusterRegistration, 16)
	for index := range registrations {
		registrations[index] = encoded
	}
	const defaultMessageLimit = 4 * 1024 * 1024
	if size := proto.Size(snapshotResponse(registrations, strings.Repeat("9", 20), true, 0, true)); size > defaultMessageLimit {
		t.Fatalf("maximal default snapshot page size = %d, exceeds %d-byte limit", size, defaultMessageLimit)
	}
}

func TestRegistryStatusError_InvalidInput(t *testing.T) {
	err := registryStatusError(fmt.Errorf("%w: bad identity", ErrInvalidRegistrationInput))
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("status code = %s, want %s", status.Code(err), codes.InvalidArgument)
	}
}

type watchResult struct {
	watcher watch.Interface
	err     error
}

type scriptedStore struct {
	mu          sync.Mutex
	snapshots   []Snapshot
	watches     []watchResult
	watchedFrom []string // the revision of each Watch call
	listOptions []ListOptions
}

func (s *scriptedStore) Check(context.Context) error { return nil }

func (s *scriptedStore) Resolve(context.Context, ResolveRequest) (Registration, bool, error) {
	return Registration{}, false, nil
}

func (s *scriptedStore) Get(context.Context, string) (Registration, error) {
	return Registration{}, nil
}

func (s *scriptedStore) List(_ context.Context, options ListOptions) (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listOptions = append(s.listOptions, options)
	if len(s.snapshots) == 0 {
		return Snapshot{}, io.EOF
	}
	result := s.snapshots[0]
	s.snapshots = s.snapshots[1:]
	return result, nil
}

func (s *scriptedStore) Watch(_ context.Context, resourceVersion string) (watch.Interface, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.watchedFrom = append(s.watchedFrom, resourceVersion)
	if len(s.watches) == 0 {
		return nil, io.EOF
	}
	result := s.watches[0]
	s.watches = s.watches[1:]
	return result.watcher, result.err
}

func (s *scriptedStore) Decode(object runtime.Object) (Registration, error) {
	return decodeRegistration(object.(*unstructured.Unstructured))
}

type watchTestStream struct {
	grpc.ServerStream
	ctx       context.Context
	mu        sync.Mutex
	messages  []*controlv1.WatchRegistrationsResponse
	nextIndex int
	notify    chan struct{}
}

func newWatchTestStream(ctx context.Context) *watchTestStream {
	return &watchTestStream{ctx: ctx, notify: make(chan struct{}, 8)}
}

func (s *watchTestStream) Context() context.Context     { return s.ctx }
func (s *watchTestStream) SetHeader(metadata.MD) error  { return nil }
func (s *watchTestStream) SendHeader(metadata.MD) error { return nil }
func (s *watchTestStream) SetTrailer(metadata.MD)       {}
func (s *watchTestStream) SendMsg(any) error            { return nil }
func (s *watchTestStream) RecvMsg(any) error            { return io.EOF }

func (s *watchTestStream) Send(response *controlv1.WatchRegistrationsResponse) error {
	s.mu.Lock()
	s.messages = append(s.messages, response)
	s.mu.Unlock()
	s.notify <- struct{}{}
	return nil
}

func (s *watchTestStream) next(t *testing.T) *controlv1.WatchRegistrationsResponse {
	t.Helper()
	select {
	case <-s.notify:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for registry event")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	message := s.messages[s.nextIndex]
	s.nextIndex++
	return message
}

func newTestRegistryService(t *testing.T, store Store) *Service {
	return newTestRegistryServiceWithLimits(t, store, 16, 1024*1024)
}

func newTestRegistryServiceWithLimits(t *testing.T, store Store, pageSize, maxMessage int) *Service {
	return newTestRegistryServiceWithLimitsAndOptions(t, store, pageSize, maxMessage)
}

func newTestRegistryServiceWithOptions(t *testing.T, store Store, options ...ServiceOption) *Service {
	return newTestRegistryServiceWithLimitsAndOptions(t, store, 16, 1024*1024, options...)
}

func newTestRegistryServiceWithLimitsAndOptions(t *testing.T, store Store, pageSize, maxMessage int, options ...ServiceOption) *Service {
	t.Helper()
	live, err := NewLiveRegistry(10, 2)
	if err != nil {
		t.Fatal(err)
	}
	logger, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelError, Format: "text", Output: os.DevNull})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	service, err := NewService(store, live, time.Millisecond, pageSize, maxMessage, logger, options...)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func testRegistration(clusterID, resourceVersion string) Registration {
	return Registration{
		SchemaVersion:   RegistrationSchemaVersion,
		ClusterID:       clusterID,
		ResourceVersion: resourceVersion,
		Provider:        "agent",
		DisplayName:     clusterID,
		RouteHost:       "r-" + clusterID + "." + testRouteDomain,
		Identity: InstallationIdentity{
			InstallationIDHash: "hash-" + clusterID,
			ClusterFingerprint: "fingerprint-" + clusterID,
		},
		Visibility:           VisibilityPolicy{SchemaVersion: VisibilitySchemaVersion, Mode: VisibilityModeUnspecified},
		Metadata:             ClusterMetadata{SchemaVersion: MetadataSchemaVersion, Attributes: map[string]string{}},
		CredentialSecretName: "secret-" + clusterID,
		IdentityRevision:     1,
		LifecycleGeneration:  1,
		Phase:                RegistrationPhasePending,
	}
}

func testRegistrationObject(t *testing.T, clusterID, resourceVersion string) *unstructured.Unstructured {
	t.Helper()
	registration := testRegistration(clusterID, resourceVersion)
	typed := newRegistrationResource("vorp-system", registration.ClusterID, registration.RouteHost, registration.CredentialSecretName, registration.Identity.InstallationIDHash, registration.Identity.ClusterFingerprint, registration.DisplayName)
	typed.Status.Phase = string(registration.Phase)
	object, err := runtime.DefaultUnstructuredConverter.ToUnstructured(typed)
	if err != nil {
		t.Fatal(err)
	}
	result := &unstructured.Unstructured{Object: object}
	result.SetResourceVersion(resourceVersion)
	return result
}
