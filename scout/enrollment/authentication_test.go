// authentication_test.go verifies that the agent's own methods need its
// certificate. The control listener lets a client in without one, for the
// first enrollment, so the check inside each method is the only one; and that
// a certificate request proves the key it asks a certificate for.
package enrollment

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
	"vortilis.com/vorpilot/internal/enterprise/registry"
)

// lifecycleStream is a WatchLifecycle stream that only carries a context.
type lifecycleStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *lifecycleStream) Context() context.Context                   { return s.ctx }
func (s *lifecycleStream) Send(*agentv1.WatchLifecycleResponse) error { return nil }

func TestService_TheAgentsMethodsNeedAVerifiedCertificate(t *testing.T) {
	certFile, _, _ := writeAgentCA(t)
	signer := &fileSigner{caCertFile: certFile}
	caHash, err := signer.currentCAPublicKeyHash()
	if err != nil {
		t.Fatal(err)
	}
	// The store would take any certificate: a refusal is the service's own.
	service := &Service{signer: signer, sessions: &registry.AgentSessionCoordinator{}, store: &certificateAuthenticationStore{
		principal:    registry.AgentPrincipal{ClusterID: "rc-agent", CAKeyHash: caHash, ExpiresAt: time.Now().Add(time.Hour)},
		registration: registry.Registration{ClusterID: "rc-agent", Phase: registry.RegistrationPhaseActive},
	}}
	shown, verified := &x509.Certificate{Raw: []byte("shown")}, &x509.Certificate{Raw: []byte("verified")}
	with := func(state tls.ConnectionState) context.Context {
		return peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: state}})
	}
	for name, ctx := range map[string]context.Context{
		"no connection":              context.Background(),
		"no TLS":                     peer.NewContext(context.Background(), &peer.Peer{}),
		"no certificate":             with(tls.ConnectionState{}),
		"a certificate not verified": with(tls.ConnectionState{PeerCertificates: []*x509.Certificate{shown}}),
		"another one was verified": with(tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{shown}, VerifiedChains: [][]*x509.Certificate{{verified}},
		}),
	} {
		_, renewErr := service.RenewCertificate(ctx, &agentv1.RenewCertificateRequest{})
		_, publishErr := service.PublishAccessCredential(ctx, &agentv1.PublishAccessCredentialRequest{ExpiresAt: timestamppb.New(time.Now().Add(time.Hour))})
		watchErr := service.WatchLifecycle(&agentv1.WatchLifecycleRequest{InstanceId: "instance-1"}, &lifecycleStream{ctx: ctx})
		for method, err := range map[string]error{"RenewCertificate": renewErr, "PublishAccessCredential": publishErr, "WatchLifecycle": watchErr} {
			if status.Code(err) != codes.Unauthenticated {
				t.Errorf("%s with %s: %v, want Unauthenticated", method, name, err)
			}
		}
	}
}

// A request for somebody else's public key, signed with one's own.
func TestFileSigner_RefusesARequestForAKeyTheAgentDoesNotHold(t *testing.T) {
	certFile, keyFile, _ := writeAgentCA(t)
	signer, err := newFileSigner(certFile, keyFile, time.Hour, 16*1024)
	if err != nil {
		t.Fatal(err)
	}
	point := func(key *ecdsa.PrivateKey) []byte {
		t.Helper()
		encoded, err := key.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	request, own := makeCSR(t, pkix.Name{}, nil)
	_, foreign := makeCSR(t, pkix.Name{}, nil)
	forged := bytes.Replace(request, point(own), point(foreign), 1)
	if bytes.Equal(forged, request) {
		t.Fatal("the request does not hold its public key as expected")
	}
	if _, err := signer.validateCSR(forged); err == nil || !strings.Contains(err.Error(), "verify CSR signature") {
		t.Fatalf("validateCSR = %v, want the signature refused", err)
	}
}
