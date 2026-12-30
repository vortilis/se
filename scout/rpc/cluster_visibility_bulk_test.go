// cluster_visibility_bulk_test.go covers BulkSetClusterVisibility
// (cluster_visibility_bulk.go): the shared check order, the request limits,
// all-or-nothing refusals that leave the document untouched, one write with
// one revision through a real store, a bulk reset of orphan and invalid
// entries, and the store error mapping.
package rpc

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
)

func cvBulkAssign(policy *sescoutv1.ClusterVisibilityPolicy, revision string, ids ...string) *sescoutv1.BulkSetClusterVisibilityRequest {
	return &sescoutv1.BulkSetClusterVisibilityRequest{ClusterIds: ids, Policy: policy, ExpectedRevision: revision}
}

func cvBulkReset(revision string, ids ...string) *sescoutv1.BulkSetClusterVisibilityRequest {
	return &sescoutv1.BulkSetClusterVisibilityRequest{ClusterIds: ids, ResetToDefault: true, ExpectedRevision: revision}
}

func TestClusterVisibilityBulk_CheckOrder(t *testing.T) {
	_, err := newCVService(t, nil, nil).BulkSetClusterVisibility(cvAdmin(), cvBulkReset("", "ctx-a"))
	assert.Equal(t, codes.FailedPrecondition, status.Code(err), "no backend")

	store := &cvStore{snapshot: cvSnapshot(t, "")}
	svc := newCVService(t, store, &cvCatalog{members: cvMembers(), ready: true})
	_, err = svc.BulkSetClusterVisibility(cvUser("dev"), cvBulkReset("", "ctx-a"))
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "non-admin")

	_, err = newCVService(t, store, &cvCatalog{ready: false}).BulkSetClusterVisibility(cvAdmin(), cvBulkReset("", "ctx-a"))
	assert.Equal(t, codes.Unavailable, status.Code(err), "catalog not ready")

	unreadable := &cvStore{snapshot: cvSnapshot(t, `{"schemaVersion":2,"clusters":{}}`)}
	_, err = newCVService(t, unreadable, &cvCatalog{members: cvMembers(), ready: true}).
		BulkSetClusterVisibility(cvAdmin(), cvBulkAssign(cvPolicy(cvAll), "", "ctx-a", "nowhere"))
	assert.Equal(t, codes.FailedPrecondition, status.Code(err), "unreadable document before NotFound")
	assert.Empty(t, store.setCalls())
	assert.Empty(t, unreadable.setCalls())
}

func TestClusterVisibilityBulk_RequestShapeAndNotFoundWriteNothing(t *testing.T) {
	store := &cvStore{snapshot: cvSnapshot(t, cvDocument(cvEntry(cvGoneAgent, "agent", "admin-only")))}
	svc := newCVService(t, store, &cvCatalog{members: cvMembers(), ready: true})
	revision := store.snapshot.Revision()
	tooMany := make([]string, MaxBulkVisibilityClusters+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("ctx-%d", i)
	}
	for label, tc := range map[string]struct {
		request *sescoutv1.BulkSetClusterVisibilityRequest
		code    codes.Code
		message string
	}{
		"nil request":          {nil, codes.InvalidArgument, "cluster_ids is required"},
		"no ids":               {cvBulkAssign(cvPolicy(cvAll), revision), codes.InvalidArgument, "cluster_ids is required"},
		"too many ids":         {cvBulkAssign(cvPolicy(cvAll), revision, tooMany...), codes.InvalidArgument, "at most 1000"},
		"empty id":             {cvBulkAssign(cvPolicy(cvAll), revision, "ctx-a", ""), codes.InvalidArgument, "empty id"},
		"id twice":             {cvBulkAssign(cvPolicy(cvAll), revision, "ctx-a", "ctx-b", "ctx-a"), codes.InvalidArgument, "listed twice"},
		"policy and reset":     {&sescoutv1.BulkSetClusterVisibilityRequest{ClusterIds: []string{"ctx-a"}, Policy: cvPolicy(cvAll), ResetToDefault: true}, codes.InvalidArgument, "exactly one"},
		"bad policy":           {cvBulkAssign(cvPolicy(cvGroups), revision, "ctx-a", cvAgentKey), codes.InvalidArgument, "ctx-a"},
		"policy for an orphan": {cvBulkAssign(cvPolicy(cvAll), revision, "ctx-a", cvGoneAgent, "nowhere"), codes.NotFound, "clusters not in the cluster catalog (2): " + cvGoneAgent + ", nowhere"},
		"reset of an unknown":  {cvBulkReset(revision, cvGoneAgent, "ctx-a", "nowhere"), codes.NotFound, "clusters neither in the catalog nor in the visibility policy (1): nowhere"},
	} {
		_, err := svc.BulkSetClusterVisibility(cvAdmin(), tc.request)
		assert.Equal(t, tc.code, status.Code(err), label)
		assert.Contains(t, status.Convert(err).Message(), tc.message, label)
	}
	assert.Empty(t, store.setCalls())
}

func TestClusterVisibilityBulk_NotFoundListsTheFirstTen(t *testing.T) {
	store := &cvStore{snapshot: cvSnapshot(t, "")}
	svc := newCVService(t, store, &cvCatalog{members: cvMembers(), ready: true})
	ids := []string{"ctx-a"}
	for i := range 12 {
		ids = append(ids, fmt.Sprintf("gone-%02d", i))
	}
	_, err := svc.BulkSetClusterVisibility(cvAdmin(), cvBulkAssign(cvPolicy(cvAll), "", ids...))
	require.Equal(t, codes.NotFound, status.Code(err))
	message := status.Convert(err).Message()
	assert.Contains(t, message, "(12)")
	assert.Contains(t, message, "gone-09 and 2 more")
	assert.NotContains(t, message, "gone-10")
}

func TestClusterVisibilityBulk_StoreErrorsMapToCodes(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		code codes.Code
	}{
		"revision mismatch":  {fmt.Errorf("%w: expected \"1\", stored \"2\"", visibility.ErrRevisionMismatch), codes.Aborted},
		"document too large": {fmt.Errorf("%w: big", visibility.ErrDocumentTooLarge), codes.ResourceExhausted},
		"write timeout":      {fmt.Errorf("get: %w", context.DeadlineExceeded), codes.DeadlineExceeded},
	} {
		store := &cvStore{snapshot: cvSnapshot(t, ""), setErr: tc.err}
		svc := newCVService(t, store, &cvCatalog{members: cvMembers(), ready: true})
		_, err := svc.BulkSetClusterVisibility(cvAdmin(), cvBulkAssign(cvPolicy(cvAll), "", "ctx-a", cvAgentKey))
		assert.Equal(t, tc.code, status.Code(err), name)
		assert.Equal(t, []string{"ctx-a," + cvAgentKey + "@"}, store.setCalls(), name)
	}
}

// One request, one write, one revision; each member keeps its own provider;
// a stale revision is Aborted and changes nothing.
func TestClusterVisibilityBulk_OneWriteThroughTheStore(t *testing.T) {
	api := newCVFakeAPI(t, "")
	store := cvRunStore(t, api)
	svc := newCVService(t, store, &cvCatalog{members: cvMembers(), ready: true})

	response, err := svc.BulkSetClusterVisibility(cvAdmin(), cvBulkAssign(cvPolicy(cvGroups, "dev"), "", cvAgentKey, "ctx-a"))
	require.NoError(t, err)
	require.NotEmpty(t, response.GetRevision())
	assert.Equal(t, []cvRow{
		{ID: cvAgentKey, Name: "spoke", Provider: cvAgent, Mode: cvGroups, Groups: "dev", Explicit: true},
		{ID: "ctx-a", Name: "ctx-a", Provider: cvDirect, Mode: cvGroups, Groups: "dev", Explicit: true},
	}, cvRows(response.GetEntries()), "rows in request order")
	assert.Equal(t, cvDocument(cvEntry("ctx-a", "direct", "groups", "dev"), cvEntry(cvAgentKey, "agent", "groups", "dev")), api.document(t))

	before := api.document(t)
	_, err = svc.BulkSetClusterVisibility(cvAdmin(), cvBulkAssign(cvPolicy(cvAll), "", "ctx-b", "prod"))
	assert.Equal(t, codes.Aborted, status.Code(err))
	assert.Equal(t, before, api.document(t), "a stale bulk write changes nothing")

	require.Eventually(t, func() bool { return store.Snapshot().Revision() == response.GetRevision() }, 5*time.Second, time.Millisecond)
	view, err := svc.GetClusterVisibility(cvAdmin(), &sescoutv1.GetClusterVisibilityRequest{})
	require.NoError(t, err)
	assert.Equal(t, response.GetRevision(), view.GetRevision())
}

// A bulk reset removes orphans, invalid entries and explicit ones in one
// write; the neighbor stays.
func TestClusterVisibilityBulk_ResetOrphansAndInvalidEntries(t *testing.T) {
	api := newCVFakeAPI(t, cvDocument(
		cvEntry("ctx-a", "direct", "admin-only"),
		`"ctx-b":{"mode":"admin-only"}`,
		cvEntry(cvCollision, "agent", "all-authenticated"),
		cvEntry(cvGoneAgent, "agent", "groups", "dev"),
		cvEntry("prod", "direct", "groups", "ops"),
	))
	store := cvRunStore(t, api)
	svc := newCVService(t, store, &cvCatalog{members: cvMembers(), ready: true})

	response, err := svc.BulkSetClusterVisibility(cvAdmin(), cvBulkReset(store.Snapshot().Revision(), cvGoneAgent, "ctx-b", cvCollision, "prod"))
	require.NoError(t, err)
	assert.Equal(t, []cvRow{
		{ID: cvGoneAgent},
		{ID: "ctx-b", Name: "ctx-b", Provider: cvDirect, Mode: cvAll},
		{ID: cvCollision, Name: cvCollision, Provider: cvDirect, Mode: cvAll},
		{ID: "prod", Name: "prod", Provider: cvDirect, Mode: cvAll},
	}, cvRows(response.GetEntries()))
	assert.Equal(t, cvDocument(cvEntry("ctx-a", "direct", "admin-only")), api.document(t))
	assert.Equal(t, 1, strings.Count(api.document(t), "ctx-a"))
}
