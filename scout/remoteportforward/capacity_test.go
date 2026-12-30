// capacity_test.go pins the answers to a full hub: a seat limit at admission
// and the manager's session limits are ResourceExhausted, other denials keep
// their codes.
package remoteportforward

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
)

func TestAdmit_SeatLimitIsResourceExhausted(t *testing.T) {
	for _, test := range []struct {
		reason controlv1.PortForwardPolicyReason
		want   codes.Code
	}{
		{controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_SEAT_LIMIT, codes.ResourceExhausted},
		{controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_USER_BLOCKED, codes.PermissionDenied},
	} {
		service := &Service{authority: &fakePortForwardAuthority{
			AdmitFunc: func(context.Context, *controlv1.AdmitPortForwardRequest) (*controlv1.AdmitPortForwardResponse, error) {
				return &controlv1.AdmitPortForwardResponse{Decision: controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY, Reason: test.reason}, nil
			},
		}}
		_, err := service.admit(context.Background(), "owner", "session")
		if got := status.Code(err); got != test.want {
			t.Errorf("admission reason %s mapped to %s, want %s", test.reason, got, test.want)
		}
	}
}

// The transport's error names an address of the hub's own network: it is the
// administrator's to read in the log, not the user's.
func TestAuthorityThatDoesNotAnswer_KeepsItsAddressToItself(t *testing.T) {
	away := status.Error(codes.Unavailable, "connection error: dial tcp 10.0.12.7:50052: connect: connection refused")
	service := &Service{authority: &fakePortForwardAuthority{
		AdmitFunc: func(context.Context, *controlv1.AdmitPortForwardRequest) (*controlv1.AdmitPortForwardResponse, error) {
			return nil, away
		},
	}}
	_, admission := service.admit(context.Background(), "owner", "session")
	for what, err := range map[string]error{"admission": admission, "check": service.mapAuthorityError(away)} {
		if status.Code(err) != codes.Unavailable || strings.Contains(err.Error(), "10.0.12.7") {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestMapRegistrationError_CapacityIsResourceExhausted(t *testing.T) {
	service := &Service{}
	for _, limit := range []error{remotepf.ErrSessionLimit, remotepf.ErrOwnerLimit} {
		mapped := service.mapRegistrationError(fmt.Errorf("admission: %w", limit))
		if got := status.Code(mapped); got != codes.ResourceExhausted {
			t.Fatalf("capacity error %v mapped to %s, want ResourceExhausted", limit, got)
		}
		if message := status.Convert(mapped).Message(); message != limit.Error() {
			t.Fatalf("capacity error message = %q, want %q", message, limit.Error())
		}
	}
	other := errors.New("unexpected registration failure")
	if mapped := service.mapRegistrationError(other); !errors.Is(mapped, other) {
		t.Fatalf("unexpected error lost its cause: %v", mapped)
	}
}
