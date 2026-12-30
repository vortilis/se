// cluster_visibility_test.go covers the visibility admin API
// (cluster_visibility.go): the order of the checks and their codes, the admin
// view (default / explicit / invalid / orphan), compare-and-swap and resets
// through a real visibility.Store on a fake clientset, and the Store error
// mapping through a fake store.
//
// The client-go fake tracker neither stamps resourceVersion nor enforces
// optimistic concurrency, so cvFakeAPI adds both with reactors (the precedent
// is visibility/fixture_test.go).
package rpc

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
)

const (
	cvNamespace = "scout-system"
	cvAgentKey  = "rc-11111111-2222-3333-4444-555555555555"
	cvCollision = "rc-direct-context" // a kubeconfig context with an agent-shaped id
	cvGoneAgent = "rc-99999999-0000-0000-0000-000000000000"
)

var cvSecretsGVR = corev1.SchemeGroupVersion.WithResource("secrets")

// --- fakes ---

// cvCatalog is the AdminMembers source; members must be sorted by key.
type cvCatalog struct {
	members []catalog.AdminMember
	ready   bool
	err     error
}

func (c *cvCatalog) AdminMembers() ([]catalog.AdminMember, bool, error) {
	return c.members, c.ready, c.err
}

// cvStore serves a fixed snapshot and records writes.
type cvStore struct {
	snapshot *visibility.Snapshot
	setErr   error
	revision string

	mu    sync.Mutex
	calls []string // clusterID[,clusterID…]@expectedRevision
}

func (s *cvStore) Snapshot() *visibility.Snapshot { return s.snapshot }

func (s *cvStore) SetMany(_ context.Context, changes []visibility.ClusterChange, expectedRevision string) (string, error) {
	ids := make([]string, len(changes))
	for i, change := range changes {
		ids[i] = change.ClusterID
	}
	s.mu.Lock()
	s.calls = append(s.calls, strings.Join(ids, ",")+"@"+expectedRevision)
	s.mu.Unlock()
	return s.revision, s.setErr
}

func (s *cvStore) SetDefault(_ context.Context, _ visibility.DefaultChange, expectedRevision string) (string, error) {
	s.mu.Lock()
	s.calls = append(s.calls, "default@"+expectedRevision)
	s.mu.Unlock()
	return s.revision, s.setErr
}

func (s *cvStore) setCalls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.calls...)
}

// cvFakeAPI is a fake clientset with resourceVersion stamping and CAS.
type cvFakeAPI struct {
	cs *k8sfake.Clientset
	rv atomic.Uint64
}

func newCVFakeAPI(t *testing.T, document string) *cvFakeAPI {
	t.Helper()
	api := &cvFakeAPI{cs: k8sfake.NewClientset()}
	api.rv.Store(100)
	if document != "" {
		secret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: visibility.SecretName, Namespace: cvNamespace, ResourceVersion: api.nextRV()},
			Data:       map[string][]byte{visibility.DataKey: []byte(document)},
		}
		require.NoError(t, api.cs.Tracker().Add(secret))
	}
	api.cs.PrependReactor("create", "secrets", func(action k8stesting.Action) (bool, k8sruntime.Object, error) {
		obj := action.(k8stesting.CreateAction).GetObject().(*corev1.Secret).DeepCopy()
		obj.ResourceVersion = api.nextRV()
		if err := api.cs.Tracker().Create(cvSecretsGVR, obj, action.GetNamespace()); err != nil {
			return true, nil, err
		}
		return true, obj, nil
	})
	api.cs.PrependReactor("update", "secrets", func(action k8stesting.Action) (bool, k8sruntime.Object, error) {
		obj := action.(k8stesting.UpdateAction).GetObject().(*corev1.Secret).DeepCopy()
		stored, err := api.cs.Tracker().Get(cvSecretsGVR, action.GetNamespace(), obj.Name)
		if err != nil {
			return true, nil, err
		}
		if stored.(*corev1.Secret).ResourceVersion != obj.ResourceVersion {
			return true, nil, apierrors.NewConflict(cvSecretsGVR.GroupResource(), obj.Name, nil)
		}
		obj.ResourceVersion = api.nextRV()
		if err := api.cs.Tracker().Update(cvSecretsGVR, obj, action.GetNamespace()); err != nil {
			return true, nil, err
		}
		return true, obj, nil
	})
	return api
}

func (a *cvFakeAPI) nextRV() string { return strconv.FormatUint(a.rv.Add(1), 10) }

// document returns the stored policies.json ("" when the Secret is absent).
func (a *cvFakeAPI) document(t *testing.T) string {
	t.Helper()
	obj, err := a.cs.Tracker().Get(cvSecretsGVR, cvNamespace, visibility.SecretName)
	if apierrors.IsNotFound(err) {
		return ""
	}
	require.NoError(t, err)
	return string(obj.(*corev1.Secret).Data[visibility.DataKey])
}

// cvRunStore builds a Store on api, runs it until the test ends and waits for
// the first load.
func cvRunStore(t *testing.T, api *cvFakeAPI) *visibility.Store {
	t.Helper()
	store, err := visibility.NewStore(api.cs, cvNamespace, visibility.Options{
		WatchRetryMin: time.Millisecond, WatchRetryMax: 10 * time.Millisecond, WriteTimeout: time.Second,
	})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		store.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	require.Eventually(t, func() bool { return store.Snapshot().Loaded() }, 5*time.Second, time.Millisecond)
	return store
}

// cvSnapshot is the loaded snapshot of a raw document ("" = no Secret).
func cvSnapshot(t *testing.T, document string) *visibility.Snapshot {
	t.Helper()
	return cvRunStore(t, newCVFakeAPI(t, document)).Snapshot()
}

// cvDocument wraps raw entries (`"id":{...}`) into a schemaVersion 1 document.
func cvDocument(entries ...string) string {
	return `{"schemaVersion":1,"clusters":{` + strings.Join(entries, ",") + `}}`
}

func cvEntry(id, provider, mode string, groups ...string) string {
	entry := fmt.Sprintf(`"%s":{"provider":"%s","mode":"%s"`, id, provider, mode)
	if len(groups) > 0 {
		entry += `,"groups":["` + strings.Join(groups, `","`) + `"]`
	}
	return entry + "}"
}

// cvMembers: two contexts, the agent-shaped context, one agent — key order.
func cvMembers() []catalog.AdminMember {
	return []catalog.AdminMember{
		{Key: "ctx-a", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, DisplayName: "ctx-a"},
		{Key: "ctx-b", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, DisplayName: "ctx-b"},
		{Key: "prod", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, DisplayName: "prod"},
		{Key: cvAgentKey, Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, DisplayName: "spoke"},
		{Key: cvCollision, Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, DisplayName: cvCollision},
	}
}

func newCVService(t *testing.T, store ClusterVisibilityStore, cat ClusterVisibilityCatalog) *ClusterVisibilityService {
	t.Helper()
	svc, err := NewClusterVisibilityService(oidcconfig.ForAdminGroups("admins"), newTestLogger(t))
	require.NoError(t, err)
	if store != nil || cat != nil {
		svc.SetBackend(store, cat)
	}
	return svc
}

func cvAdmin() context.Context {
	return identity.ContextWithIdentity(context.Background(), "admin@example.com", []string{"admins"})
}

func cvUser(groups ...string) context.Context {
	return identity.ContextWithIdentity(context.Background(), "user@example.com", groups)
}

func cvPolicy(mode sescoutv1.ClusterVisibilityMode, groups ...string) *sescoutv1.ClusterVisibilityPolicy {
	return &sescoutv1.ClusterVisibilityPolicy{Mode: mode, Groups: groups}
}

func cvAssign(id string, policy *sescoutv1.ClusterVisibilityPolicy, revision string) *sescoutv1.SetClusterVisibilityRequest {
	return &sescoutv1.SetClusterVisibilityRequest{ClusterId: id, Policy: policy, ExpectedRevision: revision}
}

func cvReset(id, revision string) *sescoutv1.SetClusterVisibilityRequest {
	return &sescoutv1.SetClusterVisibilityRequest{ClusterId: id, ResetToDefault: true, ExpectedRevision: revision}
}

// cvRow is the comparable form of one admin-view row.
type cvRow struct {
	ID, Name string
	Provider pbv1.ClusterProvider
	Mode     sescoutv1.ClusterVisibilityMode
	Groups   string
	Explicit bool
	Orphan   bool
	Invalid  bool
}

func cvRows(entries []*sescoutv1.ClusterVisibilityEntry) []cvRow {
	rows := make([]cvRow, 0, len(entries))
	for _, entry := range entries {
		rows = append(rows, cvRow{
			ID: entry.GetClusterId(), Name: entry.GetDisplayName(), Provider: entry.GetProvider(),
			Mode: entry.GetPolicy().GetMode(), Groups: strings.Join(entry.GetPolicy().GetGroups(), ","),
			Explicit: entry.GetExplicit(), Orphan: entry.GetOrphan(), Invalid: entry.GetInvalid(),
		})
	}
	return rows
}

const (
	cvDirect   = pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT
	cvAgent    = pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE
	cvAll      = sescoutv1.ClusterVisibilityMode_CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED
	cvGroups   = sescoutv1.ClusterVisibilityMode_CLUSTER_VISIBILITY_MODE_GROUPS
	cvAdminOn  = sescoutv1.ClusterVisibilityMode_CLUSTER_VISIBILITY_MODE_ADMIN_ONLY
	cvNoneMode = sescoutv1.ClusterVisibilityMode_CLUSTER_VISIBILITY_MODE_UNSPECIFIED
)

// --- check order ---

// TestClusterVisibility_NoBackendIsFailedPreconditionForEveryone: a Scout outside
// a cluster (no store / catalog) answers FailedPrecondition before the admin
// check, so a non-admin learns nothing more than an admin.
func TestClusterVisibility_NoBackendIsFailedPreconditionForEveryone(t *testing.T) {
	svc := newCVService(t, nil, nil)
	for _, ctx := range []context.Context{context.Background(), cvUser("dev"), cvAdmin()} {
		_, err := svc.GetClusterVisibility(ctx, &sescoutv1.GetClusterVisibilityRequest{})
		assert.Equal(t, codes.FailedPrecondition, status.Code(err), "Get")
		_, err = svc.SetClusterVisibility(ctx, cvReset("ctx-a", ""))
		assert.Equal(t, codes.FailedPrecondition, status.Code(err), "Set")
	}

	store := &cvStore{snapshot: cvSnapshot(t, "")}
	svc.SetBackend(store, &cvCatalog{members: cvMembers(), ready: true})
	_, err := svc.GetClusterVisibility(cvAdmin(), &sescoutv1.GetClusterVisibilityRequest{})
	require.NoError(t, err)
	svc.SetBackend(store, nil)
	_, err = svc.GetClusterVisibility(cvAdmin(), &sescoutv1.GetClusterVisibilityRequest{})
	assert.Equal(t, codes.FailedPrecondition, status.Code(err), "a half backend is no backend")

	_, err = NewClusterVisibilityService(nil, nil)
	assert.Error(t, err, "logger is required")
}

// TestClusterVisibility_NonAdminIsPermissionDenied: with a backend, a
// non-admin — including one a group policy shows clusters to — is refused
// before any state is read or written.
func TestClusterVisibility_NonAdminIsPermissionDenied(t *testing.T) {
	store := &cvStore{snapshot: cvSnapshot(t, cvDocument(cvEntry("ctx-a", "direct", "groups", "dev")))}
	svc := newCVService(t, store, &cvCatalog{members: cvMembers(), ready: true})
	for _, ctx := range []context.Context{context.Background(), cvUser("dev")} {
		_, err := svc.GetClusterVisibility(ctx, &sescoutv1.GetClusterVisibilityRequest{})
		assert.Equal(t, codes.PermissionDenied, status.Code(err), "Get")
		_, err = svc.SetClusterVisibility(ctx, cvAssign("ctx-a", cvPolicy(cvAll), store.snapshot.Revision()))
		assert.Equal(t, codes.PermissionDenied, status.Code(err), "Set")
	}
	assert.Empty(t, store.setCalls())
}

// TestClusterVisibility_UnavailableUntilPolicyAndSourcesReady: a policy that
// is not loaded, a catalog outside its epoch, or a catalog whose registry has
// not reported yet all answer Unavailable — a partial member set would make
// agent entries look like orphans.
func TestClusterVisibility_UnavailableUntilPolicyAndSourcesReady(t *testing.T) {
	notLoaded, err := visibility.NewStore(k8sfake.NewClientset(), cvNamespace, visibility.Options{
		WatchRetryMin: time.Millisecond, WatchRetryMax: time.Millisecond, WriteTimeout: time.Second,
	})
	require.NoError(t, err)
	loaded := cvSnapshot(t, "")
	for name, tc := range map[string]struct {
		store ClusterVisibilityStore
		cat   *cvCatalog
	}{
		"policy not loaded":   {notLoaded, &cvCatalog{members: cvMembers(), ready: true}},
		"catalog not running": {&cvStore{snapshot: loaded}, &cvCatalog{err: catalog.ErrNotRunning}},
		"registry not ready":  {&cvStore{snapshot: loaded}, &cvCatalog{members: cvMembers()[:3], ready: false}},
		"no source ready yet": {&cvStore{snapshot: loaded}, &cvCatalog{ready: false}},
	} {
		t.Run(name, func(t *testing.T) {
			svc := newCVService(t, tc.store, tc.cat)
			_, err := svc.GetClusterVisibility(cvAdmin(), &sescoutv1.GetClusterVisibilityRequest{})
			assert.Equal(t, codes.Unavailable, status.Code(err), "Get")
			_, err = svc.SetClusterVisibility(cvAdmin(), cvAssign("ctx-a", cvPolicy(cvAll), ""))
			assert.Equal(t, codes.Unavailable, status.Code(err), "Set")
			_, err = svc.SetClusterVisibility(cvAdmin(), cvReset(cvGoneAgent, ""))
			assert.Equal(t, codes.Unavailable, status.Code(err), "reset")
			if fake, ok := tc.store.(*cvStore); ok {
				assert.Empty(t, fake.setCalls())
			}
		})
	}
}

// TestClusterVisibility_UnreadableDocumentIsFailedPreconditionFirst: with an
// unreadable local document Get, Set and reset answer FailedPrecondition —
// before NotFound (an orphan id the document can no longer list) and before
// Aborted (a revision the caller could not have read).
func TestClusterVisibility_UnreadableDocumentIsFailedPreconditionFirst(t *testing.T) {
	for name, document := range map[string]string{
		"schemaVersion 2": `{"schemaVersion":2,"clusters":{"` + cvGoneAgent + `":{"provider":"agent","mode":"admin-only"}}}`,
		"broken JSON":     `{"schemaVersion":1,"clusters":`,
	} {
		t.Run(name, func(t *testing.T) {
			store := &cvStore{snapshot: cvSnapshot(t, document)}
			svc := newCVService(t, store, &cvCatalog{members: cvMembers(), ready: true})
			_, err := svc.GetClusterVisibility(cvAdmin(), &sescoutv1.GetClusterVisibilityRequest{})
			assert.Equal(t, codes.FailedPrecondition, status.Code(err), "Get")
			assert.Contains(t, status.Convert(err).Message(), "kubectl delete secret "+visibility.SecretName)
			for label, request := range map[string]*sescoutv1.SetClusterVisibilityRequest{
				"member, current revision": cvAssign("ctx-a", cvPolicy(cvAll), store.snapshot.Revision()),
				"member, stale revision":   cvAssign("ctx-a", cvPolicy(cvAll), "1"),
				"reset of an orphan id":    cvReset(cvGoneAgent, store.snapshot.Revision()),
				"reset of an unknown id":   cvReset("nowhere", ""),
				"policy for a non-member":  cvAssign("nowhere", cvPolicy(cvAll), ""),
			} {
				_, err := svc.SetClusterVisibility(cvAdmin(), request)
				assert.Equal(t, codes.FailedPrecondition, status.Code(err), label)
			}
			_, err = svc.SetClusterVisibility(cvUser("dev"), cvReset(cvGoneAgent, ""))
			assert.Equal(t, codes.PermissionDenied, status.Code(err), "a non-admin does not learn the document state")
			assert.Empty(t, store.setCalls())
		})
	}
}

// TestClusterVisibility_SetRequestValidationAndNotFound: request shape and
// policy errors are InvalidArgument; a policy only for members, a reset only
// for ids the catalog or the document holds. Nothing reaches the store.
func TestClusterVisibility_SetRequestValidationAndNotFound(t *testing.T) {
	store := &cvStore{snapshot: cvSnapshot(t, cvDocument(cvEntry(cvGoneAgent, "agent", "admin-only")))}
	svc := newCVService(t, store, &cvCatalog{members: cvMembers(), ready: true})
	revision := store.snapshot.Revision()
	for label, tc := range map[string]struct {
		request *sescoutv1.SetClusterVisibilityRequest
		code    codes.Code
	}{
		"nil request":              {nil, codes.InvalidArgument},
		"empty cluster id":         {cvAssign("", cvPolicy(cvAll), revision), codes.InvalidArgument},
		"policy and reset":         {&sescoutv1.SetClusterVisibilityRequest{ClusterId: "ctx-a", Policy: cvPolicy(cvAll), ResetToDefault: true}, codes.InvalidArgument},
		"neither policy nor reset": {&sescoutv1.SetClusterVisibilityRequest{ClusterId: "ctx-a"}, codes.InvalidArgument},
		"unspecified mode":         {cvAssign("ctx-a", cvPolicy(cvNoneMode), revision), codes.InvalidArgument},
		"unknown mode number":      {cvAssign("ctx-a", cvPolicy(sescoutv1.ClusterVisibilityMode(99)), revision), codes.InvalidArgument},
		"groups without groups":    {cvAssign("ctx-a", cvPolicy(cvGroups), revision), codes.InvalidArgument},
		"groups on admin-only":     {cvAssign("ctx-a", cvPolicy(cvAdminOn, "dev"), revision), codes.InvalidArgument},
		"duplicate group":          {cvAssign("ctx-a", cvPolicy(cvGroups, "dev", "dev"), revision), codes.InvalidArgument},
		"empty group name":         {cvAssign("ctx-a", cvPolicy(cvGroups, ""), revision), codes.InvalidArgument},
		"policy for an orphan id":  {cvAssign(cvGoneAgent, cvPolicy(cvAll), revision), codes.NotFound},
		"policy for an unknown id": {cvAssign("nowhere", cvPolicy(cvAll), revision), codes.NotFound},
		"reset of an unknown id":   {cvReset("nowhere", revision), codes.NotFound},
	} {
		_, err := svc.SetClusterVisibility(cvAdmin(), tc.request)
		assert.Equal(t, tc.code, status.Code(err), label)
	}
	assert.Empty(t, store.setCalls())
}

// TestClusterVisibility_StoreErrorsMapToCodes: every Store sentinel has its
// own status; an error from the fresh document the store reads (unreadable
// even though the local snapshot was fine) is FailedPrecondition too.
func TestClusterVisibility_StoreErrorsMapToCodes(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		code codes.Code
	}{
		"revision mismatch":   {fmt.Errorf("%w: expected \"1\", stored \"2\"", visibility.ErrRevisionMismatch), codes.Aborted},
		"invalid policy":      {fmt.Errorf("%w: bad", visibility.ErrInvalidPolicy), codes.InvalidArgument},
		"document too large":  {fmt.Errorf("%w: big", visibility.ErrDocumentTooLarge), codes.ResourceExhausted},
		"document unreadable": {fmt.Errorf("%w: schemaVersion 2", visibility.ErrDocumentUnreadable), codes.FailedPrecondition},
		"not loaded":          {visibility.ErrVisibilityNotLoaded, codes.Unavailable},
		"write timeout":       {fmt.Errorf("get: %w", context.DeadlineExceeded), codes.DeadlineExceeded},
		"API failure":         {errors.New("secrets is forbidden"), codes.Internal},
	} {
		store := &cvStore{snapshot: cvSnapshot(t, ""), setErr: tc.err}
		svc := newCVService(t, store, &cvCatalog{members: cvMembers(), ready: true})
		_, err := svc.SetClusterVisibility(cvAdmin(), cvAssign("ctx-a", cvPolicy(cvAll), ""))
		assert.Equal(t, tc.code, status.Code(err), name)
		assert.Equal(t, []string{"ctx-a@"}, store.setCalls(), name)
	}
}

// --- the admin view ---

// TestClusterVisibility_GetListsDefaultExplicitInvalidAndOrphans: members
// with their effective policy (default, explicit, invalid → admin-only), and
// orphans — an entry without a member, an invalid one, and a valid agent
// entry on the id a kubeconfig context owns (listed after that member).
func TestClusterVisibility_GetListsDefaultExplicitInvalidAndOrphans(t *testing.T) {
	snapshot := cvSnapshot(t, cvDocument(
		cvEntry("ctx-a", "direct", "groups", "dev", "ops"),
		`"ctx-b":{"mode":"admin-only"}`,                      // no provider: invalid
		cvEntry("prod", "agent", "all-authenticated"),        // agent provider on a non-agent key: invalid
		cvEntry(cvCollision, "agent", "all-authenticated"),   // the other provider of the member
		cvEntry(cvGoneAgent, "agent", "groups", "dev"),       // its agent was removed
		`"gone-ctx":{"provider":"direct","mode":"everyone"}`, // unknown mode, no member
	))
	svc := newCVService(t, &cvStore{snapshot: snapshot}, &cvCatalog{members: cvMembers(), ready: true})
	response, err := svc.GetClusterVisibility(cvAdmin(), &sescoutv1.GetClusterVisibilityRequest{})
	require.NoError(t, err)
	assert.Equal(t, snapshot.Revision(), response.GetRevision())
	assert.NotEmpty(t, response.GetRevision())
	assert.Equal(t, []cvRow{
		{ID: "ctx-a", Name: "ctx-a", Provider: cvDirect, Mode: cvGroups, Groups: "dev,ops", Explicit: true},
		{ID: "ctx-b", Name: "ctx-b", Provider: cvDirect, Mode: cvAdminOn, Invalid: true},
		{ID: "gone-ctx", Provider: cvDirect, Mode: cvAdminOn, Orphan: true, Invalid: true},
		{ID: "prod", Name: "prod", Provider: cvDirect, Mode: cvAdminOn, Invalid: true},
		{ID: cvAgentKey, Name: "spoke", Provider: cvAgent, Mode: cvAdminOn},
		{ID: cvGoneAgent, Provider: cvAgent, Mode: cvGroups, Groups: "dev", Explicit: true, Orphan: true},
		{ID: cvCollision, Name: cvCollision, Provider: cvDirect, Mode: cvAll},
		{ID: cvCollision, Provider: cvAgent, Mode: cvAll, Explicit: true, Orphan: true},
	}, cvRows(response.GetClusters()))
}

// TestClusterVisibility_GetWithoutSecretIsAllDefaults: before the first write
// every member has its built-in default and the revision is empty.
func TestClusterVisibility_GetWithoutSecretIsAllDefaults(t *testing.T) {
	svc := newCVService(t, &cvStore{snapshot: cvSnapshot(t, "")}, &cvCatalog{members: cvMembers(), ready: true})
	response, err := svc.GetClusterVisibility(cvAdmin(), &sescoutv1.GetClusterVisibilityRequest{})
	require.NoError(t, err)
	assert.Empty(t, response.GetRevision())
	assert.Equal(t, []cvRow{
		{ID: "ctx-a", Name: "ctx-a", Provider: cvDirect, Mode: cvAll},
		{ID: "ctx-b", Name: "ctx-b", Provider: cvDirect, Mode: cvAll},
		{ID: "prod", Name: "prod", Provider: cvDirect, Mode: cvAll},
		{ID: cvAgentKey, Name: "spoke", Provider: cvAgent, Mode: cvAdminOn},
		{ID: cvCollision, Name: cvCollision, Provider: cvDirect, Mode: cvAll},
	}, cvRows(response.GetClusters()))
}

// --- writes through a real store ---

// TestClusterVisibility_SetCompareAndSwapThroughTheStore: the first Set
// creates the Secret from the empty revision, the returned revision chains the
// next Set, a stale revision is Aborted, the provider comes from the catalog,
// and reset_to_default returns a member to its default.
func TestClusterVisibility_SetCompareAndSwapThroughTheStore(t *testing.T) {
	api := newCVFakeAPI(t, "")
	store := cvRunStore(t, api)
	svc := newCVService(t, store, &cvCatalog{members: cvMembers(), ready: true})

	first, err := svc.SetClusterVisibility(cvAdmin(), cvAssign("ctx-a", cvPolicy(cvGroups, "dev"), ""))
	require.NoError(t, err)
	require.NotEmpty(t, first.GetRevision())
	assert.Equal(t, []cvRow{{ID: "ctx-a", Name: "ctx-a", Provider: cvDirect, Mode: cvGroups, Groups: "dev", Explicit: true}},
		cvRows([]*sescoutv1.ClusterVisibilityEntry{first.GetEntry()}))

	_, err = svc.SetClusterVisibility(cvAdmin(), cvAssign("ctx-b", cvPolicy(cvAdminOn), ""))
	assert.Equal(t, codes.Aborted, status.Code(err), "the empty revision is stale once the Secret exists")

	second, err := svc.SetClusterVisibility(cvAdmin(), cvAssign(cvAgentKey, cvPolicy(cvAll), first.GetRevision()))
	require.NoError(t, err)
	assert.NotEqual(t, first.GetRevision(), second.GetRevision())
	assert.Equal(t, cvAgent, second.GetEntry().GetProvider())
	assert.Equal(t, cvDocument(cvEntry("ctx-a", "direct", "groups", "dev"), cvEntry(cvAgentKey, "agent", "all-authenticated")),
		api.document(t), "the provider is the catalog's, both entries are kept")

	_, err = svc.SetClusterVisibility(cvAdmin(), cvAssign("ctx-a", cvPolicy(cvAll), first.GetRevision()))
	assert.Equal(t, codes.Aborted, status.Code(err), "stale revision")

	reset, err := svc.SetClusterVisibility(cvAdmin(), cvReset("ctx-a", second.GetRevision()))
	require.NoError(t, err)
	assert.Equal(t, []cvRow{{ID: "ctx-a", Name: "ctx-a", Provider: cvDirect, Mode: cvAll}},
		cvRows([]*sescoutv1.ClusterVisibilityEntry{reset.GetEntry()}))

	require.Eventually(t, func() bool { return store.Snapshot().Revision() == reset.GetRevision() }, 5*time.Second, time.Millisecond)
	view, err := svc.GetClusterVisibility(cvAdmin(), &sescoutv1.GetClusterVisibilityRequest{})
	require.NoError(t, err)
	assert.Equal(t, reset.GetRevision(), view.GetRevision())
	assert.Equal(t, []cvRow{
		{ID: "ctx-a", Name: "ctx-a", Provider: cvDirect, Mode: cvAll},
		{ID: "ctx-b", Name: "ctx-b", Provider: cvDirect, Mode: cvAll},
		{ID: "prod", Name: "prod", Provider: cvDirect, Mode: cvAll},
		{ID: cvAgentKey, Name: "spoke", Provider: cvAgent, Mode: cvAll, Explicit: true},
		{ID: cvCollision, Name: cvCollision, Provider: cvDirect, Mode: cvAll},
	}, cvRows(view.GetClusters()))
}

// TestClusterVisibility_ResetRemovesOrphansAndInvalidEntries: reset_to_default
// removes an orphan (no member left to show: only cluster_id comes back), a
// member's invalid entry, and the other provider's entry on a member's id —
// each without touching the neighbors.
func TestClusterVisibility_ResetRemovesOrphansAndInvalidEntries(t *testing.T) {
	invalid := `"ctx-b":{"mode":"admin-only"}`
	api := newCVFakeAPI(t, cvDocument(
		cvEntry("ctx-a", "direct", "admin-only"),
		invalid,
		cvEntry("prod", "agent", "all-authenticated"),
		cvEntry(cvCollision, "agent", "all-authenticated"),
		cvEntry(cvGoneAgent, "agent", "groups", "dev"),
	))
	store := cvRunStore(t, api)
	svc := newCVService(t, store, &cvCatalog{members: cvMembers(), ready: true})
	revision := store.Snapshot().Revision()

	orphan, err := svc.SetClusterVisibility(cvAdmin(), cvReset(cvGoneAgent, revision))
	require.NoError(t, err)
	assert.Equal(t, []cvRow{{ID: cvGoneAgent}}, cvRows([]*sescoutv1.ClusterVisibilityEntry{orphan.GetEntry()}))

	member, err := svc.SetClusterVisibility(cvAdmin(), cvReset("ctx-b", orphan.GetRevision()))
	require.NoError(t, err)
	assert.Equal(t, []cvRow{{ID: "ctx-b", Name: "ctx-b", Provider: cvDirect, Mode: cvAll}},
		cvRows([]*sescoutv1.ClusterVisibilityEntry{member.GetEntry()}), "an invalid entry reset to the direct default")

	agentOnKey, err := svc.SetClusterVisibility(cvAdmin(), cvReset("prod", member.GetRevision()))
	require.NoError(t, err)
	collision, err := svc.SetClusterVisibility(cvAdmin(), cvReset(cvCollision, agentOnKey.GetRevision()))
	require.NoError(t, err)
	assert.Equal(t, cvDirect, collision.GetEntry().GetProvider())

	assert.Equal(t, cvDocument(cvEntry("ctx-a", "direct", "admin-only")), api.document(t), "only the neighbor is left")

	again, err := svc.SetClusterVisibility(cvAdmin(), cvReset("ctx-b", collision.GetRevision()))
	require.NoError(t, err, "a member without an entry resets to a no-op")
	assert.Equal(t, collision.GetRevision(), again.GetRevision())
}
