// server_authentication_test.go verifies, over TLS, that the authority's port
// serves scout-pf's workload alone. The token is its only guard: whoever gets
// past it admits, renews and releases port forwards for anyone.
package pfauthority

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
)

// tokenReviewer knows two tokens: scout-pf's and another workload's.
type tokenReviewer struct{}

func (tokenReviewer) Create(_ context.Context, review *authenticationv1.TokenReview, _ metav1.CreateOptions) (*authenticationv1.TokenReview, error) {
	user := map[string]string{"pf-token": "system:serviceaccount:vorp:pf", "other-token": "system:serviceaccount:vorp:other"}[review.Spec.Token]
	return &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{
		Authenticated: user != "", User: authenticationv1.UserInfo{Username: user}, Audiences: review.Spec.Audiences,
	}}, nil
}

// countingAuthorityService counts the calls that reach a handler.
type countingAuthorityService struct {
	controlv1.UnimplementedPortForwardAuthorityServiceServer
	calls atomic.Int32
}

func (s *countingAuthorityService) AdmitPortForward(context.Context, *controlv1.AdmitPortForwardRequest) (*controlv1.AdmitPortForwardResponse, error) {
	s.calls.Add(1)
	return &controlv1.AdmitPortForwardResponse{}, nil
}

func (s *countingAuthorityService) WatchPortForwardPolicy(_ *controlv1.WatchPortForwardPolicyRequest, stream controlv1.PortForwardAuthorityService_WatchPortForwardPolicyServer) error {
	s.calls.Add(1)
	return stream.Send(&controlv1.WatchPortForwardPolicyResponse{})
}

func TestPortForwardAuthorityServer_ServesOnlyTheAllowedWorkload(t *testing.T) {
	certFile, keyFile := writeAuthorityTestCertificate(t)
	runtime := pfconfig.Default()
	runtime.Authority.Enabled = true
	runtime.Authority.TLSCertFile = certFile
	runtime.Authority.TLSKeyFile = keyFile
	runtime.Authority.AllowedNamespace = "vorp"
	runtime.Authority.AllowedServiceAccount = "pf"
	service := &countingAuthorityService{}
	server, err := NewServer(*runtime, service, authorityTestEpoch{}, tokenReviewer{}, testServerLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = server.server.Serve(listener)
	}()
	t.Cleanup(func() {
		server.Stop()
		<-served
	})
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs: roots, ServerName: "authority.test", MinVersion: tls.VersionTLS12,
	})))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := controlv1.NewPortForwardAuthorityServiceClient(conn)

	for name, tc := range map[string]struct {
		authorization string
		want          codes.Code
	}{
		"no token":                 {"", codes.Unauthenticated},
		"a token nobody issued":    {"Bearer guess", codes.Unauthenticated},
		"another workload's token": {"Bearer other-token", codes.PermissionDenied},
		"scout-pf's token":         {"Bearer pf-token", codes.OK},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if tc.authorization != "" {
			ctx = metadata.AppendToOutgoingContext(ctx, "authorization", tc.authorization)
		}
		before := service.calls.Load()
		_, unaryErr := client.AdmitPortForward(ctx, &controlv1.AdmitPortForwardRequest{})
		stream, streamErr := client.WatchPortForwardPolicy(ctx, &controlv1.WatchPortForwardPolicyRequest{})
		if streamErr == nil {
			_, streamErr = stream.Recv()
		}
		cancel()
		if status.Code(unaryErr) != tc.want || status.Code(streamErr) != tc.want {
			t.Errorf("%s: call %v, stream %v; want %v for both", name, unaryErr, streamErr, tc.want)
		}
		reached := service.calls.Load() - before
		if want := map[bool]int32{true: 2, false: 0}[tc.want == codes.OK]; reached != want {
			t.Errorf("%s: %d calls reached a handler, want %d", name, reached, want)
		}
	}
}
