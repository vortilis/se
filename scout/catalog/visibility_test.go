// visibility_test.go covers the per-session Viewer seam (admin decision passed
// explicitly, OIDC adapters for the admin flag and the policy identity) and the
// single error → gRPC status mapping.
package catalog

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/clusteraccess"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
)

func TestAdminOnlyAgents(t *testing.T) {
	directMember := Member{Key: "a", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT}
	agentMember := Member{Key: uuidA, Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE}
	unknown := Member{Key: "x", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_UNSPECIFIED}

	assert.True(t, admin.Sees(directMember))
	assert.True(t, admin.Sees(agentMember))
	assert.True(t, nonAdmin.Sees(directMember))
	assert.False(t, nonAdmin.Sees(agentMember))
	assert.False(t, admin.Sees(unknown), "fail closed on an unknown provider")
	assert.False(t, nonAdmin.SeesProvider(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE))
	assert.True(t, admin.SeesProvider(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE))

	// Without a policy store nothing is ever "not loaded".
	assert.NoError(t, nonAdmin.Check(directMember))
	assert.ErrorIs(t, nonAdmin.Check(agentMember), clusteraccess.ErrNotVisible)
	assert.True(t, admin.Admin())
	assert.False(t, nonAdmin.Admin())
}

func TestOIDCIdentity(t *testing.T) {
	cfg := oidcconfig.ForAdminGroups("scout-admins")
	adminCtx := identity.ContextWithIdentity(context.Background(), "alice", []string{"dev", "scout-admins"})
	userCtx := identity.ContextWithIdentity(context.Background(), "bob", []string{"dev"})

	assert.Equal(t, visibility.Identity{Admin: true, Groups: []string{"dev", "scout-admins"}}, OIDCIdentity(cfg)(adminCtx))
	assert.Equal(t, visibility.Identity{Groups: []string{"dev"}}, OIDCIdentity(cfg)(userCtx))
	assert.Equal(t, visibility.Identity{}, OIDCIdentity(cfg)(context.Background()), "no identity")
	assert.False(t, OIDCIdentity(nil)(adminCtx).Admin, "no OIDC config: nobody is admin")
}

func TestOIDCAdminVisibility(t *testing.T) {
	cfg := oidcconfig.ForAdminGroups("scout-admins")
	agentMember := Member{Key: uuidA, Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE}

	adminCtx := identity.ContextWithIdentity(context.Background(), "alice", []string{"dev", "scout-admins"})
	userCtx := identity.ContextWithIdentity(context.Background(), "bob", []string{"dev"})

	assert.True(t, OIDCAdminVisibility(cfg)(adminCtx).Sees(agentMember))
	assert.False(t, OIDCAdminVisibility(cfg)(userCtx).Sees(agentMember))
	assert.False(t, OIDCAdminVisibility(cfg)(context.Background()).Sees(agentMember), "no identity")
	assert.False(t, OIDCAdminVisibility(nil)(adminCtx).Sees(agentMember), "no OIDC config: nobody is admin")
}

func TestToStatus(t *testing.T) {
	cases := []struct {
		err  error
		want codes.Code
	}{
		{ErrNotRunning, codes.Unavailable},
		{ErrEpochEnded, codes.Unavailable},
		{fmt.Errorf("wrapped: %w", ErrNotRunning), codes.Unavailable},
		{clusteraccess.ErrVisibilityNotLoaded, codes.Unavailable},
		{ErrSubscriberOverflow, codes.ResourceExhausted},
		{ErrNotFound, codes.NotFound},
		{ErrSubscriptionClosed, codes.Canceled},
		{context.Canceled, codes.Canceled},
		{context.DeadlineExceeded, codes.DeadlineExceeded},
		{status.Error(codes.PermissionDenied, "x"), codes.PermissionDenied},
		{errors.New("other"), codes.Internal},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, status.Code(ToStatus(tc.err)), tc.err.Error())
	}
	assert.NoError(t, ToStatus(nil))
}
