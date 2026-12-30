// attach_test.go verifies that the remote creation rolls back an admitted
// lease on every failure before publication, and that AttachPortForward
// rejects invalid capabilities and session state before stream attachment.
package remoteportforward

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/core/session"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/enterprise/pftoken"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
)

type rejectingAttachPortForwardStream struct {
	grpc.ServerStream
	ctx       context.Context
	sendCalls int
	recvCalls int
}

func (s *rejectingAttachPortForwardStream) Context() context.Context { return s.ctx }

func (s *rejectingAttachPortForwardStream) Send(*pbv1.PortForwardData) error {
	s.sendCalls++
	return nil
}

func (s *rejectingAttachPortForwardStream) Recv() (*pbv1.PortForwardData, error) {
	s.recvCalls++
	return nil, io.EOF
}

// releaseRecorder is an authority that records the lease releases.
func releaseRecorder() (*fakePortForwardAuthority, chan *controlv1.ReleasePortForwardRequest) {
	released := make(chan *controlv1.ReleasePortForwardRequest, 1)
	return &fakePortForwardAuthority{ReleaseFunc: func(_ context.Context, request *controlv1.ReleasePortForwardRequest) (*controlv1.ReleasePortForwardResponse, error) {
		released <- request
		return &controlv1.ReleasePortForwardResponse{}, nil
	}}, released
}

func expectRelease(t *testing.T, released <-chan *controlv1.ReleasePortForwardRequest, sessionID, lease, epoch string) {
	t.Helper()
	select {
	case request := <-released:
		if request.GetSessionId() != sessionID || request.GetLeaseId() != lease || request.GetAuthorityEpoch() != epoch {
			t.Fatalf("release request = %#v", request)
		}
	case <-time.After(time.Second):
		t.Fatal("the admitted lease was not released")
	}
}

func admitted(epoch, lease string, generation uint64) *controlv1.AdmitPortForwardResponse {
	return &controlv1.AdmitPortForwardResponse{
		AuthorityEpoch: epoch, Decision: controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW,
		Lease: &controlv1.PortForwardLease{LeaseId: lease, OwnerGeneration: generation},
	}
}

func TestStart_AdmittedDenyRollsBackBeforePublication(t *testing.T) {
	authority, released := releaseRecorder()
	cacheChecked := false
	cache := &fakePolicyCache{ValidateAndPublishFunc: func(_ context.Context, check remotepf.NewOperationCheck, _, _ func() error) error {
		if check.Operation != remotepf.NewOperationAdmittedCreate || check.AuthorityEpoch != "epoch" || check.OwnerGeneration != 2 {
			t.Errorf("admitted check = %#v", check)
		}
		cacheChecked = true
		return remotepf.ErrPolicyDenied
	}}
	deps := newTestDeps(t, testOptions{role: pfconfig.Role, runtime: authorityRuntime(), authority: authority, cache: cache})
	pfs := newRemoteSession(t, session.ModeRemote)
	registration := deps.svc.registration(context.Background(), "alice@example.test", admitted("epoch", "lease", 2), nil, remotepf.Request{})
	_, _, err := deps.svc.start(context.Background(), pfs, registration)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("start error = %v", err)
	}
	if !cacheChecked || deps.manager.IsRemote(pfs.ID()) || deps.sessions.IsExternal(pfs.ID()) {
		t.Fatalf("cache checked=%v published=%v", cacheChecked, deps.manager.IsRemote(pfs.ID()))
	}
	expectRelease(t, released, pfs.ID(), "lease", "epoch")
}

func TestStart_CanceledCreateNeverTransfersLifetime(t *testing.T) {
	authority, released := releaseRecorder()
	ctx, cancel := context.WithCancel(context.Background())
	tokens := &fakeTokens{generate: func(string, time.Duration) (string, error) {
		cancel()
		return "generated-before-cancel", nil
	}}
	deps := newTestDeps(t, testOptions{authority: authority, tokens: tokens})
	pfs := newRemoteSession(t, session.ModeRemote)
	registration := deps.svc.registration(ctx, "alice@example.test", admitted("epoch", "lease", 1), nil, remotepf.Request{})
	if _, _, err := deps.svc.start(ctx, pfs, registration); !errors.Is(err, context.Canceled) {
		t.Fatalf("start error = %v", err)
	}
	if deps.manager.IsRemote(pfs.ID()) {
		t.Fatal("canceled Create transferred session lifetime to manager")
	}
	expectRelease(t, released, pfs.ID(), "lease", "epoch")
}

func TestStart_TokenFailureReleasesBeforeRegistration(t *testing.T) {
	authority, released := releaseRecorder()
	tokens := &fakeTokens{generate: func(string, time.Duration) (string, error) { return "", errors.New("entropy unavailable") }}
	deps := newTestDeps(t, testOptions{authority: authority, tokens: tokens})
	pfs := newRemoteSession(t, session.ModeRemote)
	registration := deps.svc.registration(context.Background(), "alice@example.test", admitted("epoch-token", "lease-token", 7), nil, remotepf.Request{})
	if _, _, err := deps.svc.start(context.Background(), pfs, registration); err == nil || !strings.Contains(err.Error(), "entropy unavailable") {
		t.Fatalf("token failure = %v", err)
	}
	if deps.manager.IsRemote(pfs.ID()) {
		t.Fatal("token failure registered remote session")
	}
	expectRelease(t, released, pfs.ID(), "lease-token", "epoch-token")
}

func TestAttachPortForward_RejectsInvalidTokenAndSessionBeforeStreamAttachment(t *testing.T) {
	tokens, err := pftoken.NewTokenManager()
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	foreignTokens, err := pftoken.NewTokenManager()
	if err != nil {
		t.Fatalf("foreign NewTokenManager: %v", err)
	}
	deps := newTestDeps(t, testOptions{tokens: tokens})

	register := func(t *testing.T, mode session.Mode) *session.PortForwardSession {
		t.Helper()
		pfs := newRemoteSession(t, mode)
		if err := deps.sessions.Register(pfs); err != nil {
			t.Fatalf("register port-forward session: %v", err)
		}
		return pfs
	}
	embedded := register(t, session.ModeEmbedded)
	inactiveRemote := register(t, session.ModeRemote)

	execSession, err := session.NewExecSession(context.Background(), &session.ExecConfig{
		ClusterName: "test-cluster", Namespace: "default", PodName: "test-pod", Command: []string{"sh"},
		Clientset: fake.NewClientset(), RestConfig: &rest.Config{Host: "https://127.0.0.1:6443"}, SkipExecutorSetup: true,
	})
	if err != nil {
		t.Fatalf("NewExecSession: %v", err)
	}
	if err := deps.sessions.Register(execSession); err != nil {
		t.Fatalf("register exec session: %v", err)
	}

	issue := func(manager *pftoken.TokenManager, id string, ttl time.Duration) string {
		t.Helper()
		token, err := manager.GeneratePortForwardToken(id, ttl)
		if err != nil {
			t.Fatalf("generate token for %s: %v", id, err)
		}
		return token
	}
	validMissingSession := issue(tokens, "missing-session", time.Minute)
	forged := issue(foreignTokens, inactiveRemote.ID(), time.Minute)
	expired := issue(tokens, inactiveRemote.ID(), time.Nanosecond)
	time.Sleep(time.Millisecond)
	tests := []struct {
		name       string
		ctx        context.Context
		wantCode   codes.Code
		wantStatus string
	}{
		{name: "missing metadata", ctx: context.Background(), wantCode: codes.Unauthenticated, wantStatus: "missing metadata"},
		{name: "missing authorization", ctx: metadata.NewIncomingContext(context.Background(), metadata.MD{}), wantCode: codes.Unauthenticated, wantStatus: "missing authorization token"},
		{name: "forged port-forward token", ctx: incomingAuthorization(forged), wantCode: codes.Unauthenticated, wantStatus: "invalid token"},
		{name: "expired port-forward token", ctx: incomingAuthorization(expired), wantCode: codes.Unauthenticated, wantStatus: "invalid token"},
		{name: "raw OIDC id token", ctx: incomingAuthorization(newRawOIDCIDToken(t)), wantCode: codes.Unauthenticated, wantStatus: "invalid token"},
		{name: "missing session", ctx: incomingAuthorization(validMissingSession), wantCode: codes.NotFound, wantStatus: "session not found"},
		{name: "wrong session type", ctx: incomingAuthorization(issue(tokens, execSession.ID(), time.Minute)), wantCode: codes.InvalidArgument, wantStatus: "session is not a port-forward session"},
		{name: "embedded session", ctx: incomingAuthorization(issue(tokens, embedded.ID(), time.Minute)), wantCode: codes.FailedPrecondition, wantStatus: "session is not in remote mode"},
		{name: "inactive remote session", ctx: incomingAuthorization(issue(tokens, inactiveRemote.ID(), time.Minute)), wantCode: codes.FailedPrecondition, wantStatus: "session is not active"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stream := &rejectingAttachPortForwardStream{ctx: tc.ctx}
			// Through the core service, as the RPC arrives.
			err := deps.core.AttachPortForward(stream)
			if status.Code(err) != tc.wantCode {
				t.Fatalf("AttachPortForward() code = %s, want %s: %v", status.Code(err), tc.wantCode, err)
			}
			if got := status.Convert(err).Message(); !strings.Contains(got, tc.wantStatus) {
				t.Fatalf("AttachPortForward() message = %q, want substring %q", got, tc.wantStatus)
			}
			if stream.sendCalls != 0 || stream.recvCalls != 0 {
				t.Fatalf("rejected attach reached stream I/O: sends=%d recvs=%d", stream.sendCalls, stream.recvCalls)
			}
		})
	}
}

// An active remote session that is not the manager's (registered outside it)
// is refused at the claim, after the capability, lookup and state checks.
func TestAttachPortForward_SessionOutsideTheManagerIsRefusedAtTheClaim(t *testing.T) {
	tokens, err := pftoken.NewTokenManager()
	if err != nil {
		t.Fatal(err)
	}
	deps := newTestDeps(t, testOptions{tokens: tokens})
	pfs := newRemoteSession(t, session.ModeRemote)
	if err := pfs.Start(); err != nil {
		t.Fatal(err)
	}
	if err := deps.sessions.Register(pfs); err != nil {
		t.Fatal(err)
	}
	token, err := tokens.GeneratePortForwardToken(pfs.ID(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	err = deps.core.AttachPortForward(&rejectingAttachPortForwardStream{ctx: incomingAuthorization(token)})
	if status.Code(err) != codes.FailedPrecondition || !strings.Contains(status.Convert(err).Message(), "failed to claim port-forward helper") {
		t.Fatalf("attach = %v, want the claim's refusal", err)
	}
}

func incomingAuthorization(value string) context.Context {
	return metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", value))
}

func newRawOIDCIDToken(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss":   "https://issuer.example.test",
		"aud":   "scout",
		"sub":   "user-123",
		"email": "user@example.test",
		"exp":   time.Now().Add(time.Minute).Unix(),
	})
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatalf("sign OIDC token: %v", err)
	}
	return signed
}
