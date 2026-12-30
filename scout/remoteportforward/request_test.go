// request_test.go — idempotent remote CreatePortForward: the
// request key and fingerprint, the repeat answer, and the per-key
// serialization.
package remoteportforward

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/core/session"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
	"vortilis.com/vorpilot/internal/identity"
)

func podForwardRequest(key string) *pbv1.PortForwardRequest {
	return &pbv1.PortForwardRequest{
		ClusterName: "cluster", Namespace: "default",
		Target: &pbv1.PortForwardRequest_PodName{PodName: "pod"},
		Port:   8080, LocalPort: 18080, ForceMode: pbv1.PortForwardMode_REMOTE,
		RequestId: key,
	}
}

func TestRequestIdentity(t *testing.T) {
	const key = "3f2c9a6e-1b7d-4e0a-9c55-0d8e2f61a7b4"

	t.Run("an empty key deduplicates nothing", func(t *testing.T) {
		request, err := requestIdentity(podForwardRequest(""))
		if err != nil || request != (remotepf.Request{}) {
			t.Fatalf("empty key: %#v, %v", request, err)
		}
	})

	t.Run("malformed keys are InvalidArgument", func(t *testing.T) {
		for _, bad := range []string{strings.Repeat("a", maxRequestIDLen+1), "key with space", "clé", "a/b"} {
			_, err := requestIdentity(podForwardRequest(bad))
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("key %q: error = %v", bad, err)
			}
		}
	})

	t.Run("the fingerprint follows every field that decides the forward", func(t *testing.T) {
		base, err := requestIdentity(podForwardRequest(key))
		if err != nil || base.Key != key || base.Fingerprint == "" {
			t.Fatalf("base = %#v, %v", base, err)
		}
		same, _ := requestIdentity(podForwardRequest(key))
		if same.Fingerprint != base.Fingerprint {
			t.Fatal("an identical request changed the fingerprint")
		}
		for name, mutate := range map[string]func(*pbv1.PortForwardRequest){
			"cluster":   func(r *pbv1.PortForwardRequest) { r.ClusterName = "other" },
			"namespace": func(r *pbv1.PortForwardRequest) { r.Namespace = "other" },
			"pod":       func(r *pbv1.PortForwardRequest) { r.Target = &pbv1.PortForwardRequest_PodName{PodName: "other"} },
			"service": func(r *pbv1.PortForwardRequest) {
				r.Target = &pbv1.PortForwardRequest_Service{Service: &pbv1.ServiceTarget{ServiceName: "pod"}}
			},
			"port":       func(r *pbv1.PortForwardRequest) { r.Port = 9090 },
			"local port": func(r *pbv1.PortForwardRequest) { r.LocalPort = 19090 },
			"protocol":   func(r *pbv1.PortForwardRequest) { r.Protocol = pbv1.PortForwardProtocol_PORTFORWARD_PROTOCOL_SPDY },
			"force mode": func(r *pbv1.PortForwardRequest) { r.ForceMode = pbv1.PortForwardMode_AUTO },
		} {
			req := podForwardRequest(key)
			mutate(req)
			changed, _ := requestIdentity(req)
			if changed.Fingerprint == base.Fingerprint {
				t.Fatalf("%s did not change the fingerprint", name)
			}
		}

		service := func(strategy pbv1.ServiceTarget_PodSelectionStrategy) string {
			req := podForwardRequest(key)
			req.Target = &pbv1.PortForwardRequest_Service{Service: &pbv1.ServiceTarget{ServiceName: "web", Strategy: strategy}}
			identity, _ := requestIdentity(req)
			return identity.Fingerprint
		}
		if service(pbv1.ServiceTarget_FIRST_AVAILABLE) == service(pbv1.ServiceTarget_ROUND_ROBIN) {
			t.Fatal("the service pod-selection strategy did not change the fingerprint")
		}
	})
}

// repeatTestDeps registers one pending remote session created for key by
// alice, through the real creation tail (start).
func repeatTestDeps(t *testing.T, key string) (*testDeps, *session.PortForwardSession, *atomic.Int32) {
	t.Helper()
	minted := &atomic.Int32{}
	tokens := &fakeTokens{generate: func(sessionID string, ttl time.Duration) (string, error) {
		return fmt.Sprintf("token-%d-%s-%d", minted.Add(1), sessionID, ttl.Milliseconds()), nil
	}}
	deps := newTestDeps(t, testOptions{tokens: tokens})
	pfs := newRemoteSession(t, session.ModeRemote)
	request, err := requestIdentity(podForwardRequest(key))
	if err != nil {
		t.Fatal(err)
	}
	registration := deps.svc.registration(context.Background(), "alice@example.test", nil, nil, request)
	if _, _, err := deps.svc.start(context.Background(), pfs, registration); err != nil {
		t.Fatal(err)
	}
	return deps, pfs, minted
}

func TestRepeated_ReturnsThePendingSessionWithANewToken(t *testing.T) {
	const key = "attempt-1"
	deps, pfs, minted := repeatTestDeps(t, key)
	req := podForwardRequest(key)
	request, _ := requestIdentity(req)

	response, found, err := deps.svc.repeated(context.Background(), req, "alice@example.test", request)
	if err != nil || !found {
		t.Fatalf("repeat = found %v, %v", found, err)
	}
	remote := response.GetRemote()
	if response.GetSessionId() != pfs.ID() || remote.GetSessionId() != pfs.ID() {
		t.Fatalf("repeat answered session %q, want %q", response.GetSessionId(), pfs.ID())
	}
	if minted.Load() != 2 || !strings.HasPrefix(remote.GetToken(), "token-2-"+pfs.ID()) {
		t.Fatalf("repeat token = %q after %d tokens, want a second token for the session", remote.GetToken(), minted.Load())
	}
	limit := int32(pfconfig.Default().DataPlane.PendingAttachTimeout.Seconds())
	if remote.GetExpiresIn() <= 0 || remote.GetExpiresIn() > limit || remote.GetLocalPort() != req.GetLocalPort() {
		t.Fatalf("repeat expires_in=%d local_port=%d", remote.GetExpiresIn(), remote.GetLocalPort())
	}
	if got := len(deps.manager.ListForOwner("alice@example.test")); got != 1 {
		t.Fatalf("owner has %d sessions after the repeat, want 1", got)
	}
}

// End to end through the core RPC: the repeat takes the lock, finds the
// session and answers before admission — the authority is never asked for a
// second seat (an accidental creation would fail on the nil cluster manager
// anyway).
func TestCreatePortForward_RepeatReusesTheSessionWithoutAdmission(t *testing.T) {
	const key = "attempt-1"
	deps, pfs, minted := repeatTestDeps(t, key)
	var admits atomic.Int32
	deps.svc.authority = &fakePortForwardAuthority{
		AdmitFunc: func(context.Context, *controlv1.AdmitPortForwardRequest) (*controlv1.AdmitPortForwardResponse, error) {
			admits.Add(1)
			return nil, errors.New("a repeat must not be admitted again")
		},
	}
	ctx := identity.ContextWithIdentity(context.Background(), "Alice@Example.test", nil)

	response, err := deps.core.CreatePortForward(ctx, podForwardRequest(key))
	if err != nil {
		t.Fatal(err)
	}
	if response.GetSessionId() != pfs.ID() || admits.Load() != 0 || minted.Load() != 2 {
		t.Fatalf("repeat answered %q with %d admissions and %d tokens, want %q, 0, 2",
			response.GetSessionId(), admits.Load(), minted.Load(), pfs.ID())
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := deps.core.CreatePortForward(canceled, podForwardRequest(key)); !errors.Is(err, context.Canceled) {
		t.Fatalf("a repeat whose client went away = %v, want context.Canceled", err)
	}
	if minted.Load() != 2 {
		t.Fatal("a canceled repeat minted a token")
	}
}

func TestRepeated_KeyWithAnotherTargetIsInvalidArgument(t *testing.T) {
	const key = "attempt-1"
	deps, _, _ := repeatTestDeps(t, key)
	req := podForwardRequest(key)
	req.Port = 9090
	request, _ := requestIdentity(req)

	_, found, err := deps.svc.repeated(context.Background(), req, "alice@example.test", request)
	if !found || status.Code(err) != codes.InvalidArgument {
		t.Fatalf("reused key with another port = found %v, %v", found, err)
	}
}

func TestRepeated_OtherOwnerOrKeyCreatesAsBefore(t *testing.T) {
	deps, _, minted := repeatTestDeps(t, "attempt-1")
	for _, tc := range []struct{ owner, key string }{
		{"bob@example.test", "attempt-1"},
		{"alice@example.test", "attempt-2"},
	} {
		req := podForwardRequest(tc.key)
		request, _ := requestIdentity(req)
		if _, found, err := deps.svc.repeated(context.Background(), req, tc.owner, request); found || err != nil {
			t.Fatalf("%s/%s: found %v, %v", tc.owner, tc.key, found, err)
		}
	}
	if minted.Load() != 1 {
		t.Fatalf("a miss minted a token (%d minted)", minted.Load())
	}
}

func TestRequestLocks_SerializeOnlyTheSameKey(t *testing.T) {
	var locks requestLocks

	unlock := locks.lock("alice", "k1")
	acquired := make(chan struct{})
	go func() {
		defer close(acquired)
		locks.lock("alice", "k1")()
	}()
	select {
	case <-acquired:
		t.Fatal("a second attempt with the same owner and key ran concurrently")
	case <-time.After(50 * time.Millisecond):
	}

	// Another key, and the same key of another owner, do not wait.
	locks.lock("alice", "k2")()
	locks.lock("bob", "k1")()

	unlock()
	select {
	case <-acquired:
	case <-time.After(time.Second):
		t.Fatal("the waiting attempt did not run after the first finished")
	}
	locks.mu.Lock()
	left := len(locks.locks)
	locks.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d lock entries left after every attempt finished", left)
	}
}
