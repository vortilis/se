// usergroups_test.go verifies kubectl access's side of UserGroups
// (the object itself is package usergroups): its key is the
// grants' key, a grant's disabled reads fail-closed, Evaluate's order
// (expiries, then disabled, then the lease), and the kube-proxy's answer to a
// disabled user — 403 with a warning, counted, an open watch closed.
package kubeaccess

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"vortilis.com/vorpilot/internal/enterprise/usergroups"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
)

// newUserGroupsObject is the object a reconciler writes for user.
func newUserGroupsObject(user string, generation int64, groups []string, disabled bool) *unstructured.Unstructured {
	list := make([]any, len(groups))
	for i, group := range groups {
		list[i] = group
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": usergroups.APIGroup + "/" + usergroups.Version,
		"kind":       "UserGroups",
		"metadata": map[string]any{
			"name":       usergroups.Name(user),
			"namespace":  testNamespace,
			"uid":        "uid-" + UserKey(user)[:8],
			"generation": generation,
		},
		"spec": map[string]any{"user": user, "groups": list, "kubectlDisabled": disabled},
	}}
}

func TestUserGroupsKey_IsTheGrantsKey(t *testing.T) {
	for _, user := range []string{"alice@example.com", "Bob", ""} {
		if usergroups.Key(user) != UserKey(user) {
			t.Fatalf("keys of %q differ: %s / %s", user, usergroups.Key(user), UserKey(user))
		}
	}
}

func TestGrantFromObject_DisabledReadsFailClosed(t *testing.T) {
	for value, want := range map[any]bool{true: true, false: false, "yes": true, int64(0): true} {
		obj := newGrantObject(testNamespace, alice.User)
		_ = unstructured.SetNestedField(obj.Object, value, "status", "disabled")
		grant, err := grantFromObject(obj)
		if err != nil || grant.Disabled != want {
			t.Errorf("status.disabled %v: disabled %t, %v", value, grant.Disabled, err)
		}
	}
	obj := newGrantObject(testNamespace, alice.User)
	_ = unstructured.SetNestedField(obj.Object, "uid-1", "status", "userGroupsUID")
	_ = unstructured.SetNestedField(obj.Object, int64(4), "status", "userGroupsGeneration")
	if grant, _ := grantFromObject(obj); !grant.FromUserGroups() || grant.UserGroupsGeneration != 4 || grant.Disabled {
		t.Fatalf("marks read as %+v", grant)
	}
}

func TestEvaluate_DisabledAfterTheExpiriesBeforeTheLease(t *testing.T) {
	disabled := renewedGrant(now.Add(-time.Hour), 24*time.Hour)
	disabled.Disabled = true
	if got := Evaluate(freshToken(), disabled, time.Time{}, settingsWith(nil), now).Reason; got != ReasonDisabled {
		t.Fatalf("a disabled user with a live lease: %v", got)
	}
	// GC removes tokens only for expired and idle: those still win.
	expiring := settingsWith(func(s *visibility.KubectlSettings) { s.MaxLifetimeDays = 1 })
	old := freshToken()
	old.CreatedAt = now.Add(-48 * time.Hour)
	if got := Evaluate(old, disabled, now, expiring, now).Reason; got != ReasonExpired {
		t.Fatalf("an expired token of a disabled user: %v", got)
	}
	idle := renewedGrant(now.Add(-40*24*time.Hour), 24*time.Hour)
	idle.Disabled = true
	stale := freshToken()
	stale.CreatedAt = now.Add(-40 * 24 * time.Hour)
	if got := Evaluate(stale, idle, time.Time{}, settingsWith(nil), now).Reason; got != ReasonIdle {
		t.Fatalf("an idle token of a disabled user: %v", got)
	}
}

// disableGrant writes a disabled application onto the user's grant, as the
// leader's applier does.
func disableGrant(t *testing.T, h *harness, user string) {
	t.Helper()
	obj, err := h.writer.grants.Get(context.Background(), GrantName(user), metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	grant, err := grantFromObject(obj)
	if err != nil {
		t.Fatal(err)
	}
	ug := usergroups.UserGroups{Name: usergroups.Name(user), UID: "uid-1", Generation: 1, User: user, Groups: []string{"dev"}, KubectlDisabled: true}
	if _, err := h.writer.applyUserGroups(context.Background(), grant, ug, settingsWith(nil), true, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestProxy_DisabledUserIsRefusedAndTheWatchCloses(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	ended := openWatch(t, h)
	disableGrant(t, h, "alice@example.com")
	waitEnded(t, ended, "turning kubectl off")

	counted := testutil.ToFloat64(Refusals.WithLabelValues(RefusedDisabled))
	resp := h.request(t, http.MethodGet, "prod", "/api", nil)
	if code, message := statusOf(t, resp); code != http.StatusForbidden || message != msgDisabled {
		t.Fatalf("disabled: status %d %q", code, message)
	}
	if !strings.Contains(resp.Header.Get("Warning"), msgDisabled) {
		t.Fatalf("disabled: warning %q", resp.Header.Get("Warning"))
	}
	if got := testutil.ToFloat64(Refusals.WithLabelValues(RefusedDisabled)) - counted; got != 1 {
		t.Fatalf("disabled refusals counted %v, want 1", got)
	}
	// A sign-in renewal does not bring it back: it never writes disabled.
	if _, err := h.writer.Renew(context.Background(), Identity{User: "alice@example.com", Groups: []string{"dev"}, GroupsHash: "h1"}, visibility.DefaultKubectlSettings()); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the renewal in the cache", func() bool {
		grant, _ := h.proxy.opts.Store.Grant(context.Background(), "alice@example.com")
		return grant != nil && !grant.RenewedAt.IsZero()
	})
	if code, _ := statusOf(t, h.request(t, http.MethodGet, "prod", "/api", nil)); code != http.StatusForbidden {
		t.Fatalf("after a sign-in renewal: status %d", code)
	}
}
