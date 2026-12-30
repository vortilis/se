// client_registrations_test.go covers the registration catalog client against
// an in-process mTLS gRPC server with a scripted RemoteClusterRegistryService:
// paged list assembly, revision consistency, cursor pass-through on watch, the
// 16 MiB default receive limit, and client option validation.
package registry

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

const (
	registryTestServerName = "registry.test"
	registryTestRPCTimeout = 10 * time.Second
	// largeRegistryMessageBytes sits strictly between the grpc-go default
	// receive limit (4 MiB) and the registry client default (16 MiB).
	largeRegistryMessageBytes = 6 * 1024 * 1024
)

// scriptedListPage is one ListRegistrations answer keyed by the continue
// token that requests it.
type scriptedListPage struct {
	response *controlv1.ListRegistrationsResponse
	err      error
}

// fakeRegistrationServer records every request and answers from a script.
type fakeRegistrationServer struct {
	controlv1.UnimplementedRemoteClusterRegistryServiceServer

	mu            sync.Mutex
	pages         map[string]scriptedListPage
	listRequests  []*controlv1.ListRegistrationsRequest
	watchRequests []*controlv1.WatchRegistrationsRequest
	watchMessages []*controlv1.WatchRegistrationsResponse
	// holdWatch keeps the stream open after the script until the client
	// cancels, so tests can observe ctx-driven Recv unblocking.
	holdWatch bool
}

func (s *fakeRegistrationServer) ListRegistrations(_ context.Context, request *controlv1.ListRegistrationsRequest) (*controlv1.ListRegistrationsResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listRequests = append(s.listRequests, proto.Clone(request).(*controlv1.ListRegistrationsRequest))
	page, ok := s.pages[request.GetContinueToken()]
	if !ok {
		return nil, status.Errorf(codes.InvalidArgument, "unknown continue token %q", request.GetContinueToken())
	}
	return page.response, page.err
}

func (s *fakeRegistrationServer) WatchRegistrations(request *controlv1.WatchRegistrationsRequest, stream controlv1.RemoteClusterRegistryService_WatchRegistrationsServer) error {
	s.mu.Lock()
	s.watchRequests = append(s.watchRequests, proto.Clone(request).(*controlv1.WatchRegistrationsRequest))
	messages, hold := s.watchMessages, s.holdWatch
	s.mu.Unlock()
	for _, message := range messages {
		if err := stream.Send(message); err != nil {
			return err
		}
	}
	if hold {
		<-stream.Context().Done()
	}
	return nil
}

func (s *fakeRegistrationServer) recordedListRequests() []*controlv1.ListRegistrationsRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*controlv1.ListRegistrationsRequest(nil), s.listRequests...)
}

func (s *fakeRegistrationServer) recordedWatchRequests() []*controlv1.WatchRegistrationsRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*controlv1.WatchRegistrationsRequest(nil), s.watchRequests...)
}

// startRegistryTestServer serves fake over real mTLS on loopback and returns an
// AgentEnrollmentConfig pointing NewClient at it, so the production dial path
// (TLS verification + dial options) is exercised unchanged.
func startRegistryTestServer(t *testing.T, fake *fakeRegistrationServer) agentconfig.AgentEnrollmentConfig {
	t.Helper()
	pki := newRegistryTestPKI(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(pki.serverTLS)))
	controlv1.RegisterRemoteClusterRegistryServiceServer(server, fake)
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = server.Serve(listener)
	}()
	t.Cleanup(func() {
		server.Stop()
		<-served
	})
	return agentconfig.AgentEnrollmentConfig{
		RegistryAddress:        listener.Addr().String(),
		RegistryServerName:     registryTestServerName,
		RegistryCAFile:         pki.caFile,
		RegistryClientCertFile: pki.clientCertFile,
		RegistryClientKeyFile:  pki.clientKeyFile,
		RegistryRPCTimeout:     registryTestRPCTimeout,
	}
}

func newTestRegistryClient(t *testing.T, cfg agentconfig.AgentEnrollmentConfig, options ...ClientOption) *Client {
	t.Helper()
	client, err := NewClient(cfg, options...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func protoTestRegistration(clusterID string) *controlv1.RemoteClusterRegistration {
	return &controlv1.RemoteClusterRegistration{
		SchemaVersion: 1, ClusterId: clusterID, DisplayName: clusterID,
		Provider: controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_AGENT,
		Phase:    controlv1.RemoteClusterRegistrationPhase_REMOTE_CLUSTER_REGISTRATION_PHASE_ACTIVE,
	}
}

func listPage(resourceVersion, continueToken string, clusterIDs ...string) scriptedListPage {
	response := &controlv1.ListRegistrationsResponse{ResourceVersion: resourceVersion, ContinueToken: continueToken}
	for _, clusterID := range clusterIDs {
		response.Registrations = append(response.Registrations, protoTestRegistration(clusterID))
	}
	return scriptedListPage{response: response}
}

func TestClientListRegistrations_CollectsAllPagesAtOneRevision(t *testing.T) {
	fake := &fakeRegistrationServer{pages: map[string]scriptedListPage{
		"":   listPage("42", "t1", "rc-a", "rc-b"),
		"t1": listPage("42", "t2", "rc-c"),
		"t2": listPage("42", "", "rc-d", "rc-e"),
	}}
	client := newTestRegistryClient(t, startRegistryTestServer(t, fake))

	registrations, resourceVersion, err := client.ListRegistrations(context.Background(), 2)
	if err != nil {
		t.Fatal(err)
	}
	if resourceVersion != "42" {
		t.Fatalf("resource version = %q, want 42", resourceVersion)
	}
	var got []string
	for _, registration := range registrations {
		got = append(got, registration.GetClusterId())
	}
	if strings.Join(got, ",") != "rc-a,rc-b,rc-c,rc-d,rc-e" {
		t.Fatalf("registrations = %v", got)
	}
	requests := fake.recordedListRequests()
	wantTokens := []string{"", "t1", "t2"}
	if len(requests) != len(wantTokens) {
		t.Fatalf("list requests = %d, want %d", len(requests), len(wantTokens))
	}
	for index, request := range requests {
		if request.GetContinueToken() != wantTokens[index] || request.GetPageSize() != 2 {
			t.Fatalf("request %d = %v, want token %q page_size 2", index, request, wantTokens[index])
		}
	}
}

func TestClientListRegistrations_EmptyListIsOnePage(t *testing.T) {
	fake := &fakeRegistrationServer{pages: map[string]scriptedListPage{"": listPage("7", "")}}
	client := newTestRegistryClient(t, startRegistryTestServer(t, fake))

	registrations, resourceVersion, err := client.ListRegistrations(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(registrations) != 0 || resourceVersion != "7" {
		t.Fatalf("list = %v at %q, want empty at 7", registrations, resourceVersion)
	}
	if requests := fake.recordedListRequests(); len(requests) != 1 || requests[0].GetPageSize() != 0 {
		t.Fatalf("requests = %v, want one server-default page", requests)
	}
}

func TestClientListRegistrations_RejectsBrokenPagingContract(t *testing.T) {
	cases := map[string]map[string]scriptedListPage{
		"revision changes between pages": {
			"":   listPage("42", "t1", "rc-a"),
			"t1": listPage("43", "", "rc-b"),
		},
		"page without revision": {
			"": listPage("", "", "rc-a"),
		},
		"later page without revision": {
			"":   listPage("42", "t1", "rc-a"),
			"t1": listPage("", "", "rc-b"),
		},
		"continue token cycles": {
			"":   listPage("42", "t1", "rc-a"),
			"t1": listPage("42", "t2", "rc-b"),
			"t2": listPage("42", "t1", "rc-c"),
		},
	}
	for name, pages := range cases {
		t.Run(name, func(t *testing.T) {
			client := newTestRegistryClient(t, startRegistryTestServer(t, &fakeRegistrationServer{pages: pages}))
			registrations, resourceVersion, err := client.ListRegistrations(context.Background(), 0)
			if !errors.Is(err, ErrRegistrationListInconsistent) {
				t.Fatalf("error = %v, want ErrRegistrationListInconsistent", err)
			}
			if registrations != nil || resourceVersion != "" {
				t.Fatalf("partial result leaked: %v at %q", registrations, resourceVersion)
			}
		})
	}
}

func TestClientListRegistrations_PreservesRPCStatus(t *testing.T) {
	fake := &fakeRegistrationServer{pages: map[string]scriptedListPage{
		"":   listPage("42", "t1", "rc-a"),
		"t1": {err: status.Error(codes.ResourceExhausted, "retry with a smaller page_size")},
	}}
	client := newTestRegistryClient(t, startRegistryTestServer(t, fake))

	_, _, err := client.ListRegistrations(context.Background(), 0)
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("error = %v, want ResourceExhausted", err)
	}
}

func TestClientWatchRegistrations_PassesCursorAndReturnsRawMessages(t *testing.T) {
	script := []*controlv1.WatchRegistrationsResponse{
		{ResourceVersion: "50", EventType: &controlv1.WatchRegistrationsResponse_Snapshot{Snapshot: &controlv1.RegistrationSnapshot{
			Registrations: []*controlv1.RemoteClusterRegistration{protoTestRegistration("rc-a")}, Resync: true, ChunkIndex: 0, Complete: false,
		}}},
		{ResourceVersion: "50", EventType: &controlv1.WatchRegistrationsResponse_Snapshot{Snapshot: &controlv1.RegistrationSnapshot{
			Registrations: []*controlv1.RemoteClusterRegistration{protoTestRegistration("rc-b")}, Resync: true, ChunkIndex: 1, Complete: true,
		}}},
		{ResourceVersion: "51", EventType: &controlv1.WatchRegistrationsResponse_Change{Change: &controlv1.RegistrationChange{
			Type: controlv1.RegistrationChangeType_REGISTRATION_CHANGE_TYPE_DELETED, Registration: protoTestRegistration("rc-a"),
		}}},
	}
	for _, cursor := range []string{"17", ""} {
		t.Run("cursor="+cursor, func(t *testing.T) {
			fake := &fakeRegistrationServer{watchMessages: script}
			client := newTestRegistryClient(t, startRegistryTestServer(t, fake))

			stream, err := client.WatchRegistrations(context.Background(), cursor)
			if err != nil {
				t.Fatal(err)
			}
			for index, want := range script {
				got, err := stream.Recv()
				if err != nil {
					t.Fatalf("recv %d: %v", index, err)
				}
				if !proto.Equal(got, want) {
					t.Fatalf("message %d = %v, want %v", index, got, want)
				}
			}
			if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
				t.Fatalf("after script error = %v, want io.EOF", err)
			}
			requests := fake.recordedWatchRequests()
			if len(requests) != 1 || requests[0].GetAfterResourceVersion() != cursor {
				t.Fatalf("watch requests = %v, want one with after_resource_version %q", requests, cursor)
			}
		})
	}
}

func TestClientWatchRegistrations_CancelUnblocksRecv(t *testing.T) {
	fake := &fakeRegistrationServer{holdWatch: true}
	client := newTestRegistryClient(t, startRegistryTestServer(t, fake))

	ctx, cancel := context.WithCancel(context.Background())
	stream, err := client.WatchRegistrations(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	received := make(chan error, 1)
	go func() {
		_, recvErr := stream.Recv()
		received <- recvErr
	}()
	cancel()
	select {
	case err := <-received:
		if status.Code(err) != codes.Canceled {
			t.Fatalf("recv error = %v, want Canceled", err)
		}
	case <-time.After(registryTestRPCTimeout):
		t.Fatal("Recv did not unblock after ctx cancellation")
	}
}

func TestNewClient_DefaultReceiveLimitAcceptsLargeMessages(t *testing.T) {
	large := protoTestRegistration("rc-large")
	large.DisplayName = strings.Repeat("x", largeRegistryMessageBytes)
	fake := &fakeRegistrationServer{
		pages: map[string]scriptedListPage{"": {response: &controlv1.ListRegistrationsResponse{
			ResourceVersion: "9", Registrations: []*controlv1.RemoteClusterRegistration{large},
		}}},
		watchMessages: []*controlv1.WatchRegistrationsResponse{{ResourceVersion: "9", EventType: &controlv1.WatchRegistrationsResponse_Snapshot{
			Snapshot: &controlv1.RegistrationSnapshot{Registrations: []*controlv1.RemoteClusterRegistration{large}, Complete: true},
		}}},
	}
	cfg := startRegistryTestServer(t, fake)

	t.Run("default 16 MiB accepts unary and stream", func(t *testing.T) {
		client := newTestRegistryClient(t, cfg)
		registrations, _, err := client.ListRegistrations(context.Background(), 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(registrations) != 1 || len(registrations[0].GetDisplayName()) != largeRegistryMessageBytes {
			t.Fatalf("large registration was not received intact")
		}
		stream, err := client.WatchRegistrations(context.Background(), "")
		if err != nil {
			t.Fatal(err)
		}
		message, err := stream.Recv()
		if err != nil {
			t.Fatal(err)
		}
		if len(message.GetSnapshot().GetRegistrations()) != 1 {
			t.Fatalf("large snapshot chunk was not received intact")
		}
	})

	t.Run("explicit 4 MiB limit rejects the same message", func(t *testing.T) {
		client := newTestRegistryClient(t, cfg, WithMaxReceiveMessageBytes(minClientMaxReceiveMessageBytes))
		_, _, err := client.ListRegistrations(context.Background(), 0)
		if status.Code(err) != codes.ResourceExhausted {
			t.Fatalf("error = %v, want ResourceExhausted", err)
		}
	})
}

// gRPC's server closes a connection that pings more often than its policy
// allows, 5 minutes by default; the gateway keeps that default. A test cannot
// wait for the first ping, so the shortest allowed interval is checked, and
// that a client with the option connects.
func TestNewClient_KeepaliveOptionStaysWithinTheServersPolicy(t *testing.T) {
	if minClientKeepaliveTime < 5*time.Minute {
		t.Fatalf("the client may ping every %s, the server allows one in 5m", minClientKeepaliveTime)
	}
	fake := &fakeRegistrationServer{pages: map[string]scriptedListPage{"": listPage("1", "", "rc-a")}}
	client := newTestRegistryClient(t, startRegistryTestServer(t, fake), WithKeepalive(minClientKeepaliveTime, registryTestRPCTimeout))
	if _, _, err := client.ListRegistrations(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
}

func TestResolveClientOptions_DefaultsAndOverrides(t *testing.T) {
	defaults, err := resolveClientOptions(nil)
	if err != nil {
		t.Fatal(err)
	}
	if defaults.maxReceiveMessageBytes != defaultClientMaxReceiveMessageBytes || defaults.keepalive != nil {
		t.Fatalf("defaults = %+v, want 16 MiB and keepalive disabled", defaults)
	}
	if len(defaults.dialOptions()) != 1 {
		t.Fatalf("default dial options = %d, want receive limit only", len(defaults.dialOptions()))
	}

	pingTime := 2 * minClientKeepaliveTime
	resolved, err := resolveClientOptions([]ClientOption{nil, WithMaxReceiveMessageBytes(minClientMaxReceiveMessageBytes), WithKeepalive(pingTime, registryTestRPCTimeout)})
	if err != nil {
		t.Fatal(err)
	}
	if resolved.maxReceiveMessageBytes != minClientMaxReceiveMessageBytes {
		t.Fatalf("limit = %d", resolved.maxReceiveMessageBytes)
	}
	if resolved.keepalive == nil || resolved.keepalive.Time != pingTime || resolved.keepalive.Timeout != registryTestRPCTimeout || resolved.keepalive.PermitWithoutStream {
		t.Fatalf("keepalive = %+v, want %s/%s without idle pings", resolved.keepalive, pingTime, registryTestRPCTimeout)
	}
	if len(resolved.dialOptions()) != 2 {
		t.Fatalf("dial options = %d, want receive limit and keepalive", len(resolved.dialOptions()))
	}
}

func TestNewClient_RejectsInvalidOptions(t *testing.T) {
	cases := map[string]ClientOption{
		"receive limit below gateway minimum": WithMaxReceiveMessageBytes(minClientMaxReceiveMessageBytes - 1),
		"receive limit above gateway maximum": WithMaxReceiveMessageBytes(defaultClientMaxReceiveMessageBytes + 1),
		"receive limit zero":                  WithMaxReceiveMessageBytes(0),
		"keepalive below server MinTime":      WithKeepalive(minClientKeepaliveTime-time.Second, registryTestRPCTimeout),
		"keepalive time zero":                 WithKeepalive(0, registryTestRPCTimeout),
		"keepalive timeout zero":              WithKeepalive(minClientKeepaliveTime, 0),
		"keepalive timeout negative":          WithKeepalive(minClientKeepaliveTime, -time.Second),
	}
	for name, option := range cases {
		t.Run(name, func(t *testing.T) {
			// Validation runs before any file or network access, so an empty
			// config is enough to prove the option alone is rejected.
			client, err := NewClient(agentconfig.AgentEnrollmentConfig{}, option)
			if err == nil {
				_ = client.Close()
				t.Fatal("NewClient accepted an invalid option")
			}
		})
	}
}

// registryTestPKI is a throwaway CA with one server and one client leaf.
type registryTestPKI struct {
	caFile, clientCertFile, clientKeyFile string
	serverTLS                             *tls.Config
}

func newRegistryTestPKI(t *testing.T) registryTestPKI {
	t.Helper()
	now := time.Now()
	caKey := newRegistryTestKey(t)
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "registry-test-ca"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(serial int64, template *x509.Certificate) (tls.Certificate, []byte, []byte) {
		key := newRegistryTestKey(t)
		template.SerialNumber = big.NewInt(serial)
		template.NotBefore, template.NotAfter = now.Add(-time.Minute), now.Add(time.Hour)
		template.KeyUsage = x509.KeyUsageDigitalSignature
		der, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return pair, certPEM, keyPEM
	}
	serverPair, _, _ := issue(2, &x509.Certificate{DNSNames: []string{registryTestServerName}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	// The client's certificate carries the server's name too: its usage alone
	// tells it from a server's (client_server_identity_test.go).
	_, clientCertPEM, clientKeyPEM := issue(3, &x509.Certificate{
		Subject: pkix.Name{CommonName: "registry-test-client"}, DNSNames: []string{registryTestServerName},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})

	dir := t.TempDir()
	pki := registryTestPKI{
		caFile:         filepath.Join(dir, "ca.crt"),
		clientCertFile: filepath.Join(dir, "tls.crt"),
		clientKeyFile:  filepath.Join(dir, "tls.key"),
	}
	for path, content := range map[string][]byte{
		pki.caFile:         pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		pki.clientCertFile: clientCertPEM,
		pki.clientKeyFile:  clientKeyPEM,
	} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(caCert)
	pki.serverTLS = &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverPair},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs,
	}
	return pki
}

func newRegistryTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}
