// status_code.go maps the agent tunnel's errors to gRPC codes for k8sstatus,
// which knows no tunnel; the application plugs StatusCode in with
// k8sstatus.SetClassifiers. A tunnel refusal arrives as a gRPC status carrying
// a tunnelwire reason, which cannot be marked on this side, so the mapping is
// a classifier rather than a clusteraccess category. The core knows no agent
// key either, so the agent clusters' 401 is answered here too.
package remotecluster

import (
	"errors"

	"google.golang.org/grpc/codes"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
)

// StatusCode classifies the tunnel dialer's sentinels and tunnelwire reasons:
// an unreachable cluster is Unavailable, a spent connection or stream budget
// ResourceExhausted. Any other tunnel reason is an unreachable cluster. A 401
// of an agent cluster key is a credential rotation in progress: Unavailable,
// so the caller stays signed in and retries (k8sstatus.UnauthorizedCode asks
// this classifier with a canonical 401 too). The test is the syntactic key: a
// direct kubeconfig context named rc-*
// gets Unavailable instead of FailedPrecondition, and both keep the caller
// signed in.
func StatusCode(err error, clusterID string) (codes.Code, bool) {
	switch {
	case errors.Is(err, ErrTunnelDialerUnavailable), errors.Is(err, ErrTunnelCredentialInvalidated),
		errors.Is(err, ErrTunnelGatewayUnreachable):
		return codes.Unavailable, true
	case errors.Is(err, ErrTunnelConnectionLimit), tunnelwire.ReasonOf(err) == tunnelwire.ReasonStreamLimit:
		return codes.ResourceExhausted, true
	case tunnelwire.ReasonOf(err) != "":
		return codes.Unavailable, true
	case apierrors.IsUnauthorized(err) && agentconfig.IsAgentClusterKey(clusterID):
		return codes.Unavailable, true
	}
	return codes.OK, false
}
