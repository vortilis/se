// status_classifiers_test.go is the contract between the core's service tests
// and VorPilot Server's k8sstatus classifiers: the core tests map test
// stand-ins of the credential registry's and the agent tunnel's errors
// (internal/service/main_test.go); here the real errors must map to the same
// codes once Prepare installed VorPilot Server's classifiers — and some of them only
// because it did.
package hub

import (
	"fmt"
	"testing"

	"google.golang.org/grpc/codes"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	k8sfake "k8s.io/client-go/kubernetes/fake"

	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/enterprise/remotecluster"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
	"vortilis.com/vorpilot/internal/k8sstatus"
)

func TestPrepare_StatusClassifiersMapTheRealErrors(t *testing.T) {
	const agent = "rc-11111111-2222-3333-4444-555555555555"
	t.Cleanup(func() { k8sstatus.SetClassifiers() })
	k8sstatus.SetClassifiers()
	cacheClosed := fmt.Errorf("resolve: %w", registry.ErrAccessCredentialCacheClosed)
	if got := k8sstatus.Code(cacheClosed, agent, codes.Internal); got != codes.Internal {
		t.Fatalf("without VorPilot Server's classifiers the closed cache maps to %v; the test proves nothing", got)
	}

	prepared, err := prepare(prepareDeps(t, enrollmentConfig(), visOIDCConfig(), k8sfake.NewClientset()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(prepared.Release)
	for name, tc := range map[string]struct {
		err  error
		want codes.Code
	}{
		// The core's stand-ins: errTestCredentialUnavailable, errTestCredentialRevoked, errTestTunnelInvalidated.
		"unavailable credential": {fmt.Errorf("resolve: %w", registry.ErrAccessCredentialUnavailable), codes.Unavailable},
		"revoked credential":     {registry.ErrAccessCredentialRevoked, codes.PermissionDenied},
		"invalidated tunnel":     {fmt.Errorf("patch: %w", remotecluster.ErrTunnelCredentialInvalidated), codes.Unavailable},
		// Only VorPilot Server's classifiers know these.
		"closed credential cache": {cacheClosed, codes.Unavailable},
		"tunnel dialer":           {remotecluster.ErrTunnelDialerUnavailable, codes.Unavailable},
		"gateway unreachable":     {remotecluster.ErrTunnelGatewayUnreachable, codes.Unavailable},
		"connection limit":        {remotecluster.ErrTunnelConnectionLimit, codes.ResourceExhausted},
		"stream limit":            {tunnelwire.Error(codes.ResourceExhausted, tunnelwire.ReasonStreamLimit, "limit"), codes.ResourceExhausted},
		"stalled tunnel stream":   {tunnelwire.Error(codes.Aborted, tunnelwire.ReasonStalledReader, "stalled"), codes.Unavailable},
	} {
		if got := k8sstatus.Code(tc.err, agent, codes.Internal); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}

	// The core's stand-in answers an rc-* cluster's 401 as Server does:
	// the agent's rotating credential is Unavailable, in Code and in
	// UnauthorizedCode alike; a direct cluster's needs a new sign-in.
	unauthorized := apierrors.NewUnauthorized("expired")
	if got := k8sstatus.Code(unauthorized, agent, codes.Internal); got != codes.Unavailable {
		t.Errorf("agent cluster's 401: %v, want Unavailable", got)
	}
	if got := k8sstatus.UnauthorizedCode(agent); got != codes.Unavailable {
		t.Errorf("UnauthorizedCode(agent): %v, want Unavailable", got)
	}
	if got := k8sstatus.Code(unauthorized, "prod", codes.Internal); got != codes.FailedPrecondition {
		t.Errorf("direct cluster's 401: %v, want FailedPrecondition", got)
	}
}
