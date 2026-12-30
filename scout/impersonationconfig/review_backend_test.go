// review_backend_test.go tests the review backend of the access registry:
// the review client
// impersonates the reserved review user with the mapped groups whatever the
// starting context carries, and is refused where Scout would act as nobody.
package impersonationconfig

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	authorizationv1 "k8s.io/api/authorization/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/groupshash"
	"vortilis.com/vorpilot/internal/identity"
	"vortilis.com/vorpilot/internal/kubernetes"
)

// impersonationRecorder answers SelfSubjectRulesReviews and records the
// impersonation headers of each request.
type impersonationRecorder struct {
	mu     sync.Mutex
	users  []string
	groups [][]string
}

func (r *impersonationRecorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	r.users = append(r.users, req.Header.Get("Impersonate-User"))
	r.groups = append(r.groups, req.Header.Values("Impersonate-Group"))
	r.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(&authorizationv1.SelfSubjectRulesReview{
		TypeMeta: metav1.TypeMeta{APIVersion: "authorization.k8s.io/v1", Kind: "SelfSubjectRulesReview"},
	})
}

// serverBackend is a ReviewBackend over a ClusterManager of host with
// credential installed, as the hub wires both.
func serverBackend(t *testing.T, host string, credential *CallerCredential) ReviewBackend {
	t.Helper()
	cm, err := kubernetes.NewClusterManagerWithConfig(&rest.Config{Host: host, BearerToken: "token"}, "direct")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cm.Stop() })
	cm.SetAppConfig(&config.Config{})
	cm.SetCallerCredential(credential)
	return NewReviewBackend(kubernetes.NewAccessBackend(cm, 0), credential)
}

func TestReviewBackend_CallerIdentityAndGroups(t *testing.T) {
	backend := serverBackend(t, "https://127.0.0.1:1", NewCallerCredential(active(), &Config{GroupPrefix: "vp:"}, nil))
	ctx := identity.ContextWithIdentity(context.Background(), "alice@example.com", []string{"team-a", "dev"})
	key, groups, user, ok := backend.CallerIdentity(ctx)
	if !ok || user != "alice@example.com" || !slices.Equal(groups, []string{"team-a", "dev"}) ||
		key != groupshash.Hash(groups) {
		t.Fatalf("identity = %q %v %q %v", key, groups, user, ok)
	}
	if got := backend.SubjectGroups([]string{"team-a", "system:x"}); !slices.Equal(got, []string{"vp:team-a", "vp:system:x"}) {
		t.Fatalf("SubjectGroups = %q", got)
	}
	if _, _, _, ok := backend.CallerIdentity(context.Background()); ok {
		t.Fatal("a call without a user has no scope identity")
	}
}

// The review client impersonates the reserved review user with the groups it
// is given (prefixed), whatever identity the starting context carries; the
// caller client impersonates the caller asked for.
func TestReviewBackend_ReviewAndCallerClientsImpersonateWhomTheyAreAskedFor(t *testing.T) {
	recorder := &impersonationRecorder{}
	server := httptest.NewServer(recorder)
	defer server.Close()
	backend := serverBackend(t, server.URL, NewCallerCredential(active(), &Config{GroupPrefix: "vp:"}, nil))
	review := &authorizationv1.SelfSubjectRulesReview{Spec: authorizationv1.SelfSubjectRulesReviewSpec{Namespace: "team-a"}}

	caller := identity.ContextWithIdentity(context.Background(), "alice@example.com", []string{"other"})
	client, err := backend.ReviewClient(caller, "direct", []string{"team-a"})
	if err != nil {
		t.Fatalf("ReviewClient: %v", err)
	}
	if _, err := client.AuthorizationV1().SelfSubjectRulesReviews().Create(context.Background(), review, metav1.CreateOptions{}); err != nil {
		t.Fatalf("review: %v", err)
	}
	personal, err := backend.CallerClient(caller, "direct", "bob@example.com", []string{"team-b"})
	if err != nil {
		t.Fatalf("CallerClient: %v", err)
	}
	if _, err := personal.AuthorizationV1().SelfSubjectRulesReviews().Create(context.Background(), review, metav1.CreateOptions{}); err != nil {
		t.Fatalf("personal review: %v", err)
	}
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	if !slices.Equal(recorder.users, []string{"vorpilot:namespace-scope", "bob@example.com"}) {
		t.Fatalf("impersonated users = %v", recorder.users)
	}
	if !slices.Equal(recorder.groups[0], []string{"vp:team-a"}) || !slices.Equal(recorder.groups[1], []string{"vp:team-b"}) {
		t.Fatalf("impersonated groups = %v", recorder.groups)
	}
}

// The API server's refusal of the review user is the configuration problem
// the scope shows (naming the user to allow); any other failure is not; the
// review and shared-informer users name no person.
func TestReviewBackend_ReviewProblemAndSyntheticUsers(t *testing.T) {
	var backend ReviewBackend
	refused := apierrors.NewForbidden(schema.GroupResource{Resource: "users"}, "vorpilot:namespace-scope",
		errors.New(`User "system:serviceaccount:vorp:scout" cannot impersonate resource "users" in API group "" at the cluster scope`))
	const want = "Scout may not impersonate its access-review user vorpilot:namespace-scope in this cluster; " +
		"allow it in Scout's impersonate rule"
	if got := backend.ReviewProblem(refused); got != want {
		t.Fatalf("ReviewProblem(refused) = %q, want %q (the text users see)", got, want)
	}
	forbiddenElse := apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "x", errors.New("no list"))
	for _, err := range []error{nil, errors.New("timeout"), forbiddenElse} {
		if got := backend.ReviewProblem(err); got != "" {
			t.Fatalf("ReviewProblem(%v) = %q, want none", err, got)
		}
	}
	if !backend.Synthetic("vorpilot:namespace-scope") || !backend.Synthetic("vorpilot:groupset") || backend.Synthetic("alice@example.com") {
		t.Fatal("Synthetic: the review and shared-informer users only")
	}
}

// Without an active license Scout would not impersonate: the review clients
// are refused rather than reviewing with Scout's own rights.
func TestReviewBackend_ClientsRefusedWithoutImpersonation(t *testing.T) {
	backend := serverBackend(t, "https://127.0.0.1:1", NewCallerCredential(func() bool { return false }, nil, nil))
	if _, err := backend.ReviewClient(context.Background(), "direct", []string{"team-a"}); !errors.Is(err, ErrReviewWithoutImpersonation) {
		t.Fatalf("ReviewClient err = %v, want ErrReviewWithoutImpersonation", err)
	}
	if _, err := backend.CallerClient(context.Background(), "direct", "bob@example.com", nil); !errors.Is(err, ErrReviewWithoutImpersonation) {
		t.Fatalf("CallerClient err = %v, want ErrReviewWithoutImpersonation", err)
	}
}
