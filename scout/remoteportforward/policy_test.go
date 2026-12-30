// policy_test.go verifies where the port-forward policy is asked: before a
// creation, when a helper attaches, for every connection of an open port
// forward and for a repeated creation; that a denial ends the port forward
// while an authority that is out of date only makes the caller wait; and that
// a port forward ends with its helper.
package remoteportforward

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/clusteraccess"
	"vortilis.com/vorpilot/internal/core/session"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/enterprise/pftoken"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
)

// policyAnswers is what a policy that does not allow answers, and the caller's
// status for it.
var policyAnswers = map[string]struct {
	answer error
	want   codes.Code
}{
	"denied":      {remotepf.ErrPolicyDenied, codes.PermissionDenied},
	"out of date": {remotepf.ErrAuthorityStale, codes.Unavailable},
}

func TestCreatePortForward_AsksThePolicyBeforeTheAuthority(t *testing.T) {
	for name, tc := range policyAnswers {
		t.Run(name, func(t *testing.T) {
			asked := remotepf.NewOperationCheck{}
			deps := newTestDeps(t, testOptions{
				role: pfconfig.Role, runtime: authorityRuntime(),
				authority: &fakePortForwardAuthority{AdmitFunc: func(context.Context, *controlv1.AdmitPortForwardRequest) (*controlv1.AdmitPortForwardResponse, error) {
					t.Error("the authority was asked to admit it")
					return nil, tc.answer
				}},
				cache: &fakePolicyCache{CheckNewFunc: func(_ context.Context, check remotepf.NewOperationCheck) error {
					asked = check
					return tc.answer
				}},
			})
			_, err := createProdPortForward(deps, visUserCtx())
			if status.Code(err) != tc.want {
				t.Fatalf("create = %v, want %v", err, tc.want)
			}
			if asked.Operation != remotepf.NewOperationCreate || asked.NormalizedOwner != "alice@example.com" {
				t.Fatalf("the policy was asked %+v, want a creation of alice", asked)
			}
		})
	}
}

func TestAttachPortForward_AsksThePolicyAboutTheHelper(t *testing.T) {
	for name, tc := range policyAnswers {
		t.Run(name, func(t *testing.T) {
			tokens, err := pftoken.NewTokenManager()
			if err != nil {
				t.Fatal(err)
			}
			deps := newTestDeps(t, testOptions{
				tokens: tokens, role: pfconfig.Role, runtime: authorityRuntime(),
				authority: &fakePortForwardAuthority{TouchFunc: allowTouch},
				cache: &fakePolicyCache{CheckNewFunc: func(_ context.Context, check remotepf.NewOperationCheck) error {
					if check.Operation == remotepf.NewOperationAttach {
						return tc.answer
					}
					return nil
				}},
			})
			pfs := newRemoteSession(t, session.ModeRemote)
			registration := deps.svc.registration(context.Background(), "alice@example.test", admitted("epoch", "lease", 1), nil, remotepf.Request{})
			token, _, err := deps.svc.start(context.Background(), pfs, registration)
			if err != nil {
				t.Fatal(err)
			}
			err = deps.core.AttachPortForward(&rejectingAttachPortForwardStream{ctx: incomingAuthorization(token)})
			if status.Code(err) != tc.want {
				t.Fatalf("attach = %v, want %v", err, tc.want)
			}
			// Denied is over; out of date may be attached to a moment later.
			if open := deps.manager.IsRemote(pfs.ID()); open != (tc.want == codes.Unavailable) {
				t.Fatalf("the port forward is open = %v", open)
			}
		})
	}
}

// The other half, a denied connection, is denied_reason_test.go's.
func TestAttached_AnOutOfDateAuthorityRefusesTheConnectionOnly(t *testing.T) {
	deps, id, stream := attachOverGRPC(t, remotepf.ErrAuthorityStale)
	openConnection(t, stream)
	for {
		message, err := stream.Recv()
		if err != nil {
			t.Fatalf("the port forward ended: %v", err)
		}
		if message.GetTerminalError() != nil {
			t.Fatalf("the port forward ended: %v", message.GetTerminalError())
		}
		if refused := message.GetFrame().GetError(); refused != nil {
			if refused.GetCode() != pbv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_OPEN_FAILED {
				t.Fatalf("connection refused with %s", refused.GetCode())
			}
			break
		}
	}
	if !deps.manager.IsRemote(id) {
		t.Fatal("the port forward was closed")
	}
}

func TestAttached_EndsWithItsHelper(t *testing.T) {
	deps, id, stream := attachOverGRPC(t, nil)
	if err := stream.CloseSend(); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); deps.manager.IsRemote(id); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the port forward outlived its helper")
		}
	}
}

// A repeat gives a new capability for the session: the cluster may have been
// hidden from its owner since.
func TestRepeated_AsksAboutTheClusterAgain(t *testing.T) {
	const key = "attempt-1"
	req := podForwardRequest(key)
	cm := newVisCM(t, req.GetClusterName())
	minted := 0
	deps := newTestDeps(t, testOptions{cm: cm, tokens: &fakeTokens{generate: func(string, time.Duration) (string, error) {
		minted++
		return "token", nil
	}}})
	request, err := requestIdentity(req)
	if err != nil {
		t.Fatal(err)
	}
	registration := deps.svc.registration(visUserCtx(), "alice@example.com", nil, nil, request)
	if _, _, err := deps.svc.start(context.Background(), newRemoteSession(t, session.ModeRemote), registration); err != nil {
		t.Fatal(err)
	}
	if _, found, err := deps.svc.repeated(visUserCtx(), req, "alice@example.com", request); !found || err != nil || minted != 2 {
		t.Fatalf("repeat while the cluster is visible: found %v, %v, %d tokens", found, err, minted)
	}

	cm.SetAccessGate(&visGateStub{outcomes: map[string]clusteraccess.Outcome{req.GetClusterName(): clusteraccess.OutcomeInvisible}})
	response, found, err := deps.svc.repeated(visUserCtx(), req, "alice@example.com", request)
	if !found || err == nil || response != nil || minted != 2 {
		t.Fatalf("repeat after it was hidden: %v, found %v, %v, %d tokens; want it refused", response, found, err, minted)
	}
}
