// cluster_wide_review_test.go covers, end to end over the
// core's registry and this package's ReviewBackend: a caller's cluster-wide
// review (Scope.ClusterWideList) is sent only as the caller. When the license
// stops being active between the scope's identity lookup and the review, no
// review goes out with Scout's own rights and nothing is cached for the
// caller; once the license is back the caller is reviewed again.
package impersonationconfig

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"vortilis.com/vorpilot/internal/identity"
	"vortilis.com/vorpilot/internal/kubernetes/access"
)

// ssarRecorder answers every SelfSubjectAccessReview with allowed (what the
// API server would say about Scout's ServiceAccount) and records who asked.
type ssarRecorder struct {
	mu    sync.Mutex
	users []string
}

func (r *ssarRecorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	r.users = append(r.users, req.Header.Get("Impersonate-User"))
	r.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(&authorizationv1.SelfSubjectAccessReview{
		TypeMeta: metav1.TypeMeta{APIVersion: "authorization.k8s.io/v1", Kind: "SelfSubjectAccessReview"},
		Status:   authorizationv1.SubjectAccessReviewStatus{Allowed: true},
	})
}

func (r *ssarRecorder) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	users := r.users
	r.users = nil
	return users
}

func TestClusterWideList_LicenseLapseNeverReviewsAsScout(t *testing.T) {
	recorder := &ssarRecorder{}
	server := httptest.NewServer(recorder)
	defer server.Close()

	// The license is active for the first activeCalls decisions, then not.
	var calls, activeCalls atomic.Int64
	activeCalls.Store(1 << 30)
	license := func() bool { return calls.Add(1) <= activeCalls.Load() }
	backend := serverBackend(t, server.URL, NewCallerCredential(license, &Config{GroupPrefix: "vp:"}, nil))
	registry := access.NewGrantedRegistry(backend, nil, access.Config{}, nil)
	defer registry.Stop()

	alice := identity.ContextWithIdentity(context.Background(), "alice@example.com", []string{"dev"})
	scope, release := registry.Acquire(alice, "direct")
	defer release()
	if scope == nil {
		t.Fatal("no scope for an acted caller")
	}
	nodes := schema.GroupVersionResource{Version: "v1", Resource: "nodes"}

	if allowed, known := scope.ClusterWideList(alice, nodes); !allowed || !known {
		t.Fatalf("license active: allowed=%v known=%v, want the caller's answer", allowed, known)
	}
	for _, user := range recorder.take() {
		if user != "alice@example.com" {
			t.Fatalf("a review was sent as %q, want alice", user)
		}
	}

	// bob (same groups set, own cache key): the license holds for the identity
	// lookup only, then lapses before the review.
	bob := identity.ContextWithIdentity(context.Background(), "bob@example.com", []string{"dev"})
	activeCalls.Store(calls.Load() + 1)
	if allowed, known := scope.ClusterWideList(bob, nodes); allowed || known {
		t.Fatalf("license lapsed: allowed=%v known=%v, want not known", allowed, known)
	}
	if sent := recorder.take(); len(sent) != 0 {
		t.Fatalf("reviews sent while the license lapsed: %q (with Scout's own rights)", sent)
	}

	activeCalls.Store(1 << 30)
	if _, known := scope.ClusterWideList(bob, nodes); !known {
		t.Fatal("license back: bob's own review must answer")
	}
	if sent := recorder.take(); len(sent) == 0 || slices.ContainsFunc(sent, func(user string) bool { return user != "bob@example.com" }) {
		t.Fatalf("reviews after the lapse = %q, want bob's own (nothing cached from the lapse)", sent)
	}
}
