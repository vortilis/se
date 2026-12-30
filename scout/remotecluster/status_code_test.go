// status_code_test.go pins StatusCode: a refusal arriving
// as a gRPC status with a tunnel reason is ResourceExhausted for a spent stream
// budget and Unavailable for any other reason, whatever code the status itself
// carries; an error without a reason is not recognized; a 401 is Unavailable
// for an agent cluster key only — the core knows no agent key, so without this
// answer an agent's rotating credential would ask for a new sign-in.
package remotecluster

import (
	"errors"
	"fmt"
	"testing"

	"google.golang.org/grpc/codes"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
)

const testAgentKey = "rc-11111111-2222-3333-4444-555555555555"

func TestStatusCode_TunnelReasons(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
		want codes.Code
		ok   bool
	}{
		{"stream limit", tunnelwire.Error(codes.Unavailable, tunnelwire.ReasonStreamLimit, "too many streams"), codes.ResourceExhausted, true},
		{"wrapped stream limit", fmt.Errorf("open stream: %w", tunnelwire.Error(codes.ResourceExhausted, tunnelwire.ReasonStreamLimit, "x")), codes.ResourceExhausted, true},
		{"no agent", tunnelwire.Error(codes.FailedPrecondition, tunnelwire.ReasonNoAgent, "no agent connected"), codes.Unavailable, true},
		{"gateway draining", tunnelwire.Error(codes.Unavailable, tunnelwire.ReasonGatewayDraining, "draining"), codes.Unavailable, true},
		{"connection limit sentinel", ErrTunnelConnectionLimit, codes.ResourceExhausted, true},
		{"unrelated error", errors.New("boom"), codes.OK, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := StatusCode(tt.err, testAgentKey)
			if got != tt.want || ok != tt.ok {
				t.Fatalf("StatusCode() = %s %v, want %s %v", got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestStatusCode_UnauthorizedOnlyForAgentKeys(t *testing.T) {
	unauthorized := apierrors.NewUnauthorized("expired")
	for _, tt := range []struct {
		name, cluster string
		err           error
		ok            bool
	}{
		{"agent key", testAgentKey, unauthorized, true},
		{"wrapped, agent key", testAgentKey, fmt.Errorf("list pods: %w", unauthorized), true},
		{"direct cluster", "prod", unauthorized, false},
		{"no cluster", "", unauthorized, false},
		{"bare prefix", "rc-", unauthorized, false},
		{"other error, agent key", testAgentKey, errors.New("boom"), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := StatusCode(tt.err, tt.cluster)
			if ok != tt.ok || (ok && got != codes.Unavailable) {
				t.Fatalf("StatusCode() = %s %v, want Unavailable %v", got, ok, tt.ok)
			}
		})
	}
}
