// access_status_test.go verifies how access credential publication errors
// reach the agent: every stale rotation is Aborted, as older agents expect,
// and only the one whose credential is not newer than the current one carries
// the reason a current agent's writer reads as "try again later".
package enrollment

import (
	"fmt"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
)

func TestAccessCredentialStatusTellsNotNewerApart(t *testing.T) {
	tests := []struct {
		name   string
		err    error
		code   codes.Code
		reason tunnelwire.Reason
	}{
		{"not newer", fmt.Errorf("publish: %w", registry.ErrAccessCredentialNotNewer), codes.Aborted, tunnelwire.ReasonAccessCredentialNotNewer},
		{"other stale rotation", registry.ErrAccessCredentialStale, codes.Aborted, ""},
		{"tombstoned epoch", registry.ErrAccessCredentialRevoked, codes.FailedPrecondition, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := accessCredentialEnrollmentStatusError(tt.err)
			if got := status.Code(err); got != tt.code {
				t.Fatalf("code = %v, want %v", got, tt.code)
			}
			if got := tunnelwire.ReasonOf(err); got != tt.reason {
				t.Fatalf("reason = %q, want %q", got, tt.reason)
			}
		})
	}
	if accessCredentialEnrollmentStatusError(fmt.Errorf("unrelated")) != nil {
		t.Fatal("an unrelated error must be left to the caller")
	}
}
