// health_probe_test.go covers the network half of the agent-cluster health
// check against an httptest API server: the healthy path, a probe without reviews, each failing step with
// its status, a denied impersonation review, a 403 on /readyz that is not a
// failure, no server at
// all, that every probe dials afresh and closes its connection afterwards,
// and that a dial still in flight ends with its probe.
package catalog

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"

	"vortilis.com/vorpilot/internal/kubernetes"
)

// healthTestServer is a minimal API server for the probe: /readyz and the
// SelfSubjectAccessReview endpoint, each scriptable.
type healthTestServer struct {
	*httptest.Server
	readyz       atomic.Int32 // HTTP status of /readyz
	reviewStatus atomic.Int32 // HTTP status of a review (201 → answer by deny*)
	denyUsers    atomic.Bool
	denyGroups   atomic.Bool
	reviews      atomic.Int32 // reviews asked
	connections  atomic.Int32
	closed       atomic.Int32
}

func newHealthTestServer(t *testing.T) *healthTestServer {
	t.Helper()
	s := &healthTestServer{}
	s.readyz.Store(http.StatusOK)
	s.reviewStatus.Store(http.StatusCreated)
	mux := http.NewServeMux()
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		status := int(s.readyz.Load())
		if status != http.StatusOK {
			writeAPIStatus(w, status)
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", func(w http.ResponseWriter, r *http.Request) {
		s.reviews.Add(1)
		if status := int(s.reviewStatus.Load()); status != http.StatusCreated {
			writeAPIStatus(w, status)
			return
		}
		var review authorizationv1.SelfSubjectAccessReview
		if err := json.NewDecoder(r.Body).Decode(&review); err != nil || review.Spec.ResourceAttributes == nil {
			writeAPIStatus(w, http.StatusBadRequest)
			return
		}
		resource := review.Spec.ResourceAttributes.Resource
		denied := (resource == "users" && s.denyUsers.Load()) || (resource == "groups" && s.denyGroups.Load())
		review.Status = authorizationv1.SubjectAccessReviewStatus{Allowed: !denied}
		if denied {
			review.Status.Reason = "no RBAC policy matched"
		}
		review.APIVersion, review.Kind = "authorization.k8s.io/v1", "SelfSubjectAccessReview"
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(review)
	})
	s.Server = httptest.NewUnstartedServer(mux)
	s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			s.connections.Add(1)
		case http.StateClosed:
			s.closed.Add(1)
		}
	}
	s.Start()
	t.Cleanup(s.Close)
	return s
}

func writeAPIStatus(w http.ResponseWriter, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(metav1.Status{
		TypeMeta: metav1.TypeMeta{Kind: "Status", APIVersion: "v1"},
		Status:   metav1.StatusFailure, Code: int32(code), Message: http.StatusText(code),
	})
}

func newHealthTestClient(t *testing.T, server *healthTestServer) AgentHealthClient {
	t.Helper()
	return newHealthTestClientWithDial(t, server.URL, nil)
}

func newHealthTestClientWithDial(t *testing.T, host string, dial func(context.Context, string, string) (net.Conn, error)) AgentHealthClient {
	t.Helper()
	cm, err := kubernetes.NewClusterManagerWithConfig(&rest.Config{
		Host: host, Timeout: 5 * time.Second, Dial: dial,
		ContentConfig: rest.ContentConfig{ContentType: "application/json"}, // the test server speaks JSON only
	}, "agent-health")
	require.NoError(t, err)
	t.Cleanup(func() { _ = cm.Stop() })
	client, err := ConfigHealthClients{Configs: cm}.NewAgentHealthClient(t.Context(), "agent-health")
	require.NoError(t, err)
	t.Cleanup(client.Close)
	return client
}

func TestAgentHealthProbe_Healthy(t *testing.T) {
	server := newHealthTestServer(t)
	observation := newHealthTestClient(t, server).Probe(t.Context(), true)
	assert.True(t, observation.Healthy(), "%+v", observation)
}

// Without reviews only /readyz goes to the cluster: a
// permission lost meanwhile shows at the next check that asks for them.
func TestAgentHealthProbe_WithoutReviewsAsksReadyzAlone(t *testing.T) {
	server := newHealthTestServer(t)
	server.denyUsers.Store(true)
	client := newHealthTestClient(t, server)
	observation := client.Probe(t.Context(), false)
	assert.True(t, observation.Healthy(), "%+v", observation)
	assert.Zero(t, server.reviews.Load())

	assert.Equal(t, AgentHealthStepImpersonateUsers, client.Probe(t.Context(), true).Step)
	assert.Equal(t, int32(1), server.reviews.Load(), "a denied review ends the probe")

	server.readyz.Store(http.StatusInternalServerError)
	assert.Equal(t, AgentHealthStepReadyz, client.Probe(t.Context(), false).Step, "/readyz still decides alone")
}

func TestAgentHealthProbe_FailingSteps(t *testing.T) {
	for _, tt := range []struct {
		name    string
		script  func(*healthTestServer)
		step    string
		status  int
		denied  bool
		errored bool
	}{
		{"API not ready", func(s *healthTestServer) { s.readyz.Store(http.StatusInternalServerError) }, AgentHealthStepReadyz, http.StatusInternalServerError, false, true},
		{"credential rejected", func(s *healthTestServer) { s.readyz.Store(http.StatusUnauthorized) }, AgentHealthStepReadyz, http.StatusUnauthorized, false, true},
		{"users not impersonable", func(s *healthTestServer) { s.denyUsers.Store(true) }, AgentHealthStepImpersonateUsers, 0, true, false},
		{"groups not impersonable", func(s *healthTestServer) { s.denyGroups.Store(true) }, AgentHealthStepImpersonateGroups, 0, true, false},
		{"review forbidden", func(s *healthTestServer) { s.reviewStatus.Store(http.StatusForbidden) }, AgentHealthStepImpersonateUsers, http.StatusForbidden, false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := newHealthTestServer(t)
			tt.script(server)
			observation := newHealthTestClient(t, server).Probe(t.Context(), true)
			assert.False(t, observation.Healthy())
			assert.Equal(t, tt.step, observation.Step)
			assert.Equal(t, tt.status, observation.Status)
			assert.Equal(t, tt.denied, observation.Denied)
			assert.Equal(t, tt.errored, observation.Err != nil, "%v", observation.Err)
			if tt.denied {
				assert.Equal(t, "no RBAC policy matched", observation.Reason)
			}
		})
	}
}

func TestAgentHealthProbe_ReadyzForbiddenIsNotAFailure(t *testing.T) {
	server := newHealthTestServer(t)
	server.readyz.Store(http.StatusForbidden)
	observation := newHealthTestClient(t, server).Probe(t.Context(), true)
	assert.True(t, observation.Healthy(), "a 403 proves the API answered and authenticated: %+v", observation)

	server.denyUsers.Store(true)
	observation = newHealthTestClient(t, server).Probe(t.Context(), true)
	assert.Equal(t, AgentHealthStepImpersonateUsers, observation.Step, "the reviews still decide")
}

func TestAgentHealthProbe_NoServer(t *testing.T) {
	server := newHealthTestServer(t)
	client := newHealthTestClient(t, server)
	server.Close()
	observation := client.Probe(t.Context(), true)
	assert.Equal(t, AgentHealthStepReadyz, observation.Step)
	assert.Zero(t, observation.Status, "no response at all")
	require.Error(t, observation.Err)
}

func TestAgentHealthProbe_DialsAfreshEveryProbe(t *testing.T) {
	server := newHealthTestServer(t)
	client := newHealthTestClient(t, server)
	for range 3 {
		require.True(t, client.Probe(t.Context(), true).Healthy())
	}
	assert.Equal(t, int32(3), server.connections.Load(),
		"each probe opens its own connection, so a dead tunnel shows as a dial failure")
	assert.Eventually(t, func() bool { return server.closed.Load() == 3 }, 5*time.Second, 10*time.Millisecond,
		"no probe keeps its connection (a tunnel) open until the next check")
	client.Close()
	client.Close() // idempotent
}

// A dial net/http detached from a timed-out request must end with the probe,
// not run on to its own timeout holding a tunnel slot.
func TestAgentHealthProbe_DialEndsWithTheProbe(t *testing.T) {
	dialEnded := make(chan error, 1)
	client := newHealthTestClientWithDial(t, "https://agent.invalid", func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done() // a silent agent: the dial only ever ends by cancellation
		dialEnded <- ctx.Err()
		return nil, ctx.Err()
	})
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	observation := client.Probe(ctx, true)
	require.ErrorIs(t, observation.Err, context.DeadlineExceeded)
	select {
	case err := <-dialEnded:
		assert.ErrorIs(t, err, context.Canceled, "the probe's end cancelled the dial")
	case <-time.After(2 * time.Second):
		t.Fatal("the dial outlived its probe")
	}
}
