// cluster_visibility_default_test.go covers SetDefaultClusterVisibility:
// the order of its checks, the one write through a real
// store, and what the admin view says about the default.
package rpc

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
)

func cvDefault(policy *sescoutv1.ClusterVisibilityPolicy, kubectl *sescoutv1.KubectlRule, revision string) *sescoutv1.SetDefaultClusterVisibilityRequest {
	return &sescoutv1.SetDefaultClusterVisibilityRequest{
		Policy: policy, ResetToBuiltIn: policy == nil, KubectlRule: kubectl, ExpectedRevision: revision,
	}
}

func TestSetDefaultClusterVisibility_ChecksInOrder(t *testing.T) {
	request := cvDefault(cvPolicy(cvGroups, "dev"), nil, "")
	ready := &cvCatalog{members: cvMembers(), ready: true}

	_, err := newCVService(t, nil, nil).SetDefaultClusterVisibility(cvAdmin(), request)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err), "no backend")

	store := &cvStore{snapshot: cvSnapshot(t, "")}
	_, err = newCVService(t, store, ready).SetDefaultClusterVisibility(cvUser("dev"), request)
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "not an admin")

	for name, bad := range map[string]*sescoutv1.SetDefaultClusterVisibilityRequest{
		"neither policy nor reset": {},
		"policy and reset":         {Policy: cvPolicy(cvAll), ResetToBuiltIn: true},
		"no mode":                  cvDefault(cvPolicy(cvNoneMode), nil, ""),
		"groups without a group":   cvDefault(cvPolicy(cvGroups), nil, ""),
		"kubectl without a mode":   cvDefault(cvPolicy(cvAll), &sescoutv1.KubectlRule{}, ""),
	} {
		_, err := newCVService(t, store, ready).SetDefaultClusterVisibility(cvAdmin(), bad)
		assert.Equal(t, codes.InvalidArgument, status.Code(err), name)
	}
	// The groups of a kubectl rule are the store's to check.
	real := cvRunStore(t, newCVFakeAPI(t, ""))
	_, err = newCVService(t, real, ready).SetDefaultClusterVisibility(cvAdmin(),
		cvDefault(cvPolicy(cvAll), &sescoutv1.KubectlRule{Mode: sescoutv1.KubectlMode_KUBECTL_MODE_GROUPS}, ""))
	assert.Equal(t, codes.InvalidArgument, status.Code(err), "kubectl groups without a group")

	_, err = newCVService(t, store, &cvCatalog{}).SetDefaultClusterVisibility(cvAdmin(), request)
	assert.Equal(t, codes.Unavailable, status.Code(err), "the catalog is not ready")
	unreadable := &cvStore{snapshot: cvSnapshot(t, `{"schemaVersion":2}`)}
	_, err = newCVService(t, unreadable, ready).SetDefaultClusterVisibility(cvAdmin(), request)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err), "unreadable document")
	assert.Empty(t, store.setCalls())
	assert.Empty(t, unreadable.setCalls())
}

func TestSetDefaultClusterVisibility_ThroughTheStore(t *testing.T) {
	own := cvEntry("prod", "direct", "admin-only")
	api := newCVFakeAPI(t, cvDocument(own))
	store := cvRunStore(t, api)
	svc := newCVService(t, store, &cvCatalog{members: cvMembers(), ready: true})
	view, err := svc.GetClusterVisibility(cvAdmin(), &sescoutv1.GetClusterVisibilityRequest{})
	require.NoError(t, err)
	require.NotNil(t, view.GetDefaultPolicy(), "always sent: its absence means an older Scout")
	assert.False(t, view.GetDefaultPolicy().GetConfigured())

	everyone := &sescoutv1.KubectlRule{Mode: sescoutv1.KubectlMode_KUBECTL_MODE_ALL_AUTHENTICATED}
	set, err := svc.SetDefaultClusterVisibility(cvAdmin(), cvDefault(cvPolicy(cvGroups, "dev"), everyone, view.GetRevision()))
	require.NoError(t, err)
	assert.True(t, set.GetDefaultPolicy().GetConfigured())
	assert.Equal(t, []string{"dev"}, set.GetDefaultPolicy().GetPolicy().GetGroups())

	_, err = svc.SetDefaultClusterVisibility(cvAdmin(), cvDefault(nil, nil, view.GetRevision()))
	assert.Equal(t, codes.Aborted, status.Code(err), "stale revision")

	atRevision := func(revision string) *sescoutv1.GetClusterVisibilityResponse {
		require.Eventually(t, func() bool { return store.Snapshot().Revision() == revision }, 5*time.Second, time.Millisecond)
		view, err := svc.GetClusterVisibility(cvAdmin(), &sescoutv1.GetClusterVisibilityRequest{})
		require.NoError(t, err)
		return view
	}
	assert.Equal(t, []cvRow{
		{ID: "ctx-a", Name: "ctx-a", Provider: cvDirect, Mode: cvGroups, Groups: "dev"},
		{ID: "ctx-b", Name: "ctx-b", Provider: cvDirect, Mode: cvGroups, Groups: "dev"},
		{ID: "prod", Name: "prod", Provider: cvDirect, Mode: cvAdminOn, Explicit: true},
		{ID: cvAgentKey, Name: "spoke", Provider: cvAgent, Mode: cvGroups, Groups: "dev"},
		{ID: cvCollision, Name: cvCollision, Provider: cvDirect, Mode: cvGroups, Groups: "dev"},
	}, cvRows(atRevision(set.GetRevision()).GetClusters()), "the default on every cluster without its own policy")
	settings, err := store.Snapshot().Kubectl()
	require.NoError(t, err)
	for _, provider := range []visibility.Provider{visibility.ProviderDirect, visibility.ProviderAgent} {
		assert.Equal(t, visibility.ModeAllAuthenticated, settings.Defaults[provider].Policy.Mode, provider)
	}

	// A cluster reset to the default shows the hub's, not the built-in one.
	reset, err := svc.SetClusterVisibility(cvAdmin(), cvReset("prod", set.GetRevision()))
	require.NoError(t, err)
	assert.Equal(t, []cvRow{{ID: "prod", Name: "prod", Provider: cvDirect, Mode: cvGroups, Groups: "dev"}},
		cvRows([]*sescoutv1.ClusterVisibilityEntry{reset.GetEntry()}))
	atRevision(reset.GetRevision())

	builtIn, err := svc.SetDefaultClusterVisibility(cvAdmin(), cvDefault(nil, nil, reset.GetRevision()))
	require.NoError(t, err)
	assert.False(t, builtIn.GetDefaultPolicy().GetConfigured())
	rows := cvRows(atRevision(builtIn.GetRevision()).GetClusters())
	assert.Equal(t, cvRow{ID: "prod", Name: "prod", Provider: cvDirect, Mode: cvAll}, rows[2])
	assert.Equal(t, cvRow{ID: cvAgentKey, Name: "spoke", Provider: cvAgent, Mode: cvAdminOn}, rows[3])
}

func TestClusterVisibility_AnUnreadableDefaultIsSaidAndCanBeReplaced(t *testing.T) {
	api := newCVFakeAPI(t, `{"schemaVersion":1,"default":{"mode":"public"},"clusters":{}}`)
	store := cvRunStore(t, api)
	svc := newCVService(t, store, &cvCatalog{members: cvMembers(), ready: true})
	view, err := svc.GetClusterVisibility(cvAdmin(), &sescoutv1.GetClusterVisibilityRequest{})
	require.NoError(t, err)
	assert.True(t, view.GetDefaultPolicy().GetInvalid())
	assert.True(t, view.GetDefaultPolicy().GetConfigured())
	assert.Nil(t, view.GetDefaultPolicy().GetPolicy())
	for _, row := range cvRows(view.GetClusters()) {
		assert.Equal(t, cvAdminOn, row.Mode, row.ID)
		assert.False(t, row.Invalid, "%s has no entry to reset", row.ID)
	}
	fixed, err := svc.SetDefaultClusterVisibility(cvAdmin(), cvDefault(cvPolicy(cvAll), nil, view.GetRevision()))
	require.NoError(t, err)
	assert.False(t, fixed.GetDefaultPolicy().GetInvalid())
}

// A kubectl rule outlives its cluster (it may only be away), so the admin view
// has to show it and its reset has to remove it: alone or with the entry. On a
// member the reset leaves the kubectl rule: it has a field of its own.
func TestClusterVisibility_AKubectlRuleWithoutAClusterIsAnOrphan(t *testing.T) {
	section := `"kubectl":{"defaults":{"direct":{"mode":"admin-only"},"agent":{"mode":"admin-only"}},"clusters":{` +
		`"away":{"provider":"direct","mode":"off"},"both":{"provider":"direct","mode":"groups","groups":["ops"]},` +
		`"ctx-a":{"provider":"direct","mode":"off"}},"leaseHours":24,"idleDays":30,"maxLifetimeDays":0}`
	document := cvDocument(cvEntry("both", "direct", "admin-only"), cvEntry("ctx-a", "direct", "admin-only"))
	api := newCVFakeAPI(t, document[:len(document)-1]+","+section+"}")
	store := cvRunStore(t, api)
	svc := newCVService(t, store, &cvCatalog{members: cvMembers(), ready: true})
	view, err := svc.GetClusterVisibility(cvAdmin(), &sescoutv1.GetClusterVisibilityRequest{})
	require.NoError(t, err)
	orphans := map[string]*sescoutv1.ClusterVisibilityEntry{}
	for _, row := range view.GetClusters() {
		if row.GetOrphan() {
			orphans[row.GetClusterId()] = row
		} else {
			assert.Nil(t, row.GetKubectlRule(), "%s is a member", row.GetClusterId())
		}
	}
	require.Len(t, orphans, 2)
	assert.Equal(t, sescoutv1.KubectlMode_KUBECTL_MODE_OFF, orphans["away"].GetKubectlRule().GetMode())
	assert.False(t, orphans["away"].GetExplicit(), "no visibility entry")
	assert.Equal(t, []string{"ops"}, orphans["both"].GetKubectlRule().GetGroups())
	assert.True(t, orphans["both"].GetExplicit())

	request := cvBulkReset(view.GetRevision(), "away", "both", "ctx-a")
	// Shown as gone, back since: a conflict, not a reset of a live cluster.
	request.GoneClusterIds = []string{"away", "both", "ctx-a"}
	_, err = svc.BulkSetClusterVisibility(cvAdmin(), request)
	assert.Equal(t, codes.Aborted, status.Code(err))
	one := cvReset("ctx-a", view.GetRevision())
	one.ClusterGone = true
	_, err = svc.SetClusterVisibility(cvAdmin(), one)
	assert.Equal(t, codes.Aborted, status.Code(err))
	assign := cvAssign("away", cvPolicy(cvAll), view.GetRevision())
	assign.ClusterGone = true
	_, err = svc.SetClusterVisibility(cvAdmin(), assign)
	assert.Error(t, err)
	assert.Equal(t, view.GetRevision(), store.Snapshot().Revision(), "nothing was written")

	request.GoneClusterIds = []string{"away", "both"}
	reset, err := svc.BulkSetClusterVisibility(cvAdmin(), request)
	require.NoError(t, err)
	require.Eventually(t, func() bool { return store.Snapshot().Revision() == reset.GetRevision() }, 5*time.Second, time.Millisecond)
	settings, err := store.Snapshot().Kubectl()
	require.NoError(t, err)
	assert.Len(t, settings.Clusters, 1)
	assert.True(t, settings.Clusters["ctx-a"].Rule.Off, "the member keeps its kubectl rule")
	assert.Empty(t, store.Snapshot().Entries())
}

// A kubeconfig cluster may leave the catalog for a moment while its row is
// reset: without cluster_gone (an older page too) its kubectl rule stays.
func TestClusterVisibility_AResetKeepsTheKubectlRuleUnlessTheClusterWasShownAsGone(t *testing.T) {
	document := cvDocument(cvEntry("away", "direct", "admin-only"))
	section := `"kubectl":{"defaults":{"direct":{"mode":"all-authenticated"},"agent":{"mode":"admin-only"}},` +
		`"clusters":{"away":{"provider":"direct","mode":"off"}},"leaseHours":24,"idleDays":30,"maxLifetimeDays":0}`
	for gone, left := range map[bool]int{false: 1, true: 0} {
		api := newCVFakeAPI(t, document[:len(document)-1]+","+section+"}")
		store := cvRunStore(t, api)
		svc := newCVService(t, store, &cvCatalog{members: cvMembers(), ready: true})
		request := cvReset("away", store.Snapshot().Revision())
		request.ClusterGone = gone
		response, err := svc.SetClusterVisibility(cvAdmin(), request)
		require.NoError(t, err)
		require.Eventually(t, func() bool { return store.Snapshot().Revision() == response.GetRevision() }, 5*time.Second, time.Millisecond)
		settings, err := store.Snapshot().Kubectl()
		require.NoError(t, err)
		assert.Len(t, settings.Clusters, left, "cluster_gone = %v", gone)
		assert.Empty(t, store.Snapshot().Entries())
	}
}

func TestSetDefaultClusterVisibility_UnreadableKubectlSectionIsRefusedWhole(t *testing.T) {
	document := `{"schemaVersion":1,"clusters":{},"kubectl":{"bogus":true}}`
	api := newCVFakeAPI(t, document)
	store := cvRunStore(t, api)
	svc := newCVService(t, store, &cvCatalog{members: cvMembers(), ready: true})
	off := &sescoutv1.KubectlRule{Mode: sescoutv1.KubectlMode_KUBECTL_MODE_OFF}
	_, err := svc.SetDefaultClusterVisibility(cvAdmin(), cvDefault(cvPolicy(cvAll), off, store.Snapshot().Revision()))
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Contains(t, status.Convert(err).Message(), "nothing was changed")
	assert.Equal(t, document, api.document(t))
}
