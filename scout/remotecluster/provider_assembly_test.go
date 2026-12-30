// provider_assembly_test.go wires the real access-credential cache, the
// provider and the gateway dialer resolver: a routine renewal in
// the middle of a series of requests and dials from clients of the old version
// refuses none of them and hands out the current token, and a revocation
// right after closes the tunnels and refuses the old version.
package remotecluster

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/registry"
)

// assemblySource serves one cluster's credential and its watch from a channel.
type assemblySource struct {
	initial   *controlv1.AgentAccessCredential
	responses chan *controlv1.WatchAccessCredentialResponse
}

type assemblyStream struct {
	ctx       context.Context
	responses chan *controlv1.WatchAccessCredentialResponse
}

func (s *assemblySource) GetAccessCredential(context.Context, string) (*controlv1.GetAccessCredentialResponse, error) {
	return &controlv1.GetAccessCredentialResponse{Credential: proto.Clone(s.initial).(*controlv1.AgentAccessCredential)}, nil
}

func (s *assemblySource) WatchAccessCredential(ctx context.Context, _ *controlv1.WatchAccessCredentialRequest) (registry.AccessCredentialStream, error) {
	return &assemblyStream{ctx: ctx, responses: s.responses}, nil
}

func (s *assemblyStream) Recv() (*controlv1.WatchAccessCredentialResponse, error) {
	select {
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	case response := <-s.responses:
		return response, nil
	}
}

func assemblyCredential(revision uint64, token string) *controlv1.AgentAccessCredential {
	return &controlv1.AgentAccessCredential{
		SchemaVersion: 1, ClusterId: "rc-one", State: controlv1.AccessCredentialState_ACCESS_CREDENTIAL_STATE_CURRENT,
		AccessRevision: revision, IdentityRevision: 7, LifecycleGeneration: 9,
		RouteHost: "route-rc-one.tunnel.test", ApiHost: "kubernetes.default.svc", ApiPort: 443,
		TlsServerName: "kubernetes.default.svc", CaBundlePem: []byte("test-ca"), BearerToken: token,
		ExpiresAt: timestamppb.New(time.Now().Add(time.Duration(revision) * time.Hour)),
		Audience:  "https://kubernetes.default.svc",
	}
}

func assemblyEvent(kind controlv1.AccessCredentialChangeType, resourceVersion string, credential *controlv1.AgentAccessCredential) *controlv1.WatchAccessCredentialResponse {
	response := &controlv1.WatchAccessCredentialResponse{
		ResourceVersion: resourceVersion, Type: kind, ClusterId: "rc-one", RegistrationUid: "uid-one",
	}
	if credential != nil {
		credential.ResourceVersion = resourceVersion
		response.Credential = credential
		response.AccessRevision = credential.GetAccessRevision()
		response.IdentityRevision = credential.GetIdentityRevision()
		response.LifecycleGeneration = credential.GetLifecycleGeneration()
	}
	return response
}

func TestAssembly_RoutineRenewalMidSeriesRefusesNoOldClient(t *testing.T) {
	source := &assemblySource{initial: assemblyCredential(1, "token-1"), responses: make(chan *controlv1.WatchAccessCredentialResponse, 4)}
	source.responses <- assemblyEvent(controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_UPSERTED, "41", assemblyCredential(1, "token-1"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cache, err := registry.NewAccessCredentialCache(ctx, source, 4, 10*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cache.Close()
	dialers := testGatewayDialerResolver(t, 64)
	provider, err := NewProvider(cache, dialers) // binds the cache as the dialer's authorizer
	if err != nil {
		t.Fatal(err)
	}
	events := make(chan registry.AccessCredentialInvalidation, 8)
	provider.SetInvalidationHandler(func(event registry.AccessCredentialInvalidation) { events <- event })

	resolveCtx, resolveCancel := context.WithTimeout(ctx, 5*time.Second)
	old, err := cache.Resolve(resolveCtx, "rc-one")
	resolveCancel()
	if err != nil {
		t.Fatal(err)
	}
	tunnelCtx, finishTunnel, err := dialers.beginAuthorization("rc-one", old.Version(), old.AuthorizationGeneration)
	if err != nil {
		t.Fatal(err)
	}
	defer finishTunnel()

	// A client of the old version keeps requesting and dialing across the
	// renewal; none of it may be refused.
	stop := make(chan struct{})
	var refusals atomic.Int32
	var series sync.WaitGroup
	series.Add(1)
	go func() {
		defer series.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			grant, err := cache.BeginRequest("rc-one", old.Version(), old.AuthorizationGeneration)
			if err != nil {
				refusals.Add(1)
				continue
			}
			grant.Finish()
			if _, finish, err := dialers.beginAuthorization("rc-one", old.Version(), old.AuthorizationGeneration); err != nil {
				refusals.Add(1)
			} else {
				finish()
			}
		}
	}()
	time.Sleep(20 * time.Millisecond)
	source.responses <- assemblyEvent(controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_UPSERTED, "42", assemblyCredential(2, "token-2"))
	if event := receiveAssemblyEvent(t, events); !event.RoutineRenewal {
		t.Fatalf("expected a routine renewal, got %#v", event)
	}
	time.Sleep(20 * time.Millisecond)
	close(stop)
	series.Wait()
	if n := refusals.Load(); n != 0 {
		t.Fatalf("%d requests or dials of the old version refused across a routine renewal", n)
	}
	if tunnelCtx.Err() != nil {
		t.Fatal("a routine renewal closed an established tunnel")
	}
	grant, err := cache.BeginRequest("rc-one", old.Version(), old.AuthorizationGeneration)
	if err != nil || grant.Token != "token-2" {
		t.Fatalf("old client got %q (%v), want the current token", grant.Token, err)
	}
	grant.Finish()

	source.responses <- assemblyEvent(controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_TOMBSTONE, "43", nil)
	if event := receiveAssemblyEvent(t, events); event.RoutineRenewal {
		t.Fatalf("a revocation counted as routine: %#v", event)
	}
	select {
	case <-tunnelCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("a revocation left the tunnel open")
	}
	if _, _, err := dialers.beginAuthorization("rc-one", old.Version(), old.AuthorizationGeneration); !errors.Is(err, ErrTunnelCredentialInvalidated) {
		t.Fatalf("a dial of the old version after a revocation: %v", err)
	}
}

// receiveAssemblyEvent returns the next invalidation, past the availability
// reports the provider forwards too.
func receiveAssemblyEvent(t *testing.T, events chan registry.AccessCredentialInvalidation) registry.AccessCredentialInvalidation {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case event := <-events:
			if event.Reason == "credential-available" {
				continue
			}
			return event
		case <-deadline:
			t.Fatal("no invalidation")
			return registry.AccessCredentialInvalidation{}
		}
	}
}
