// access_test.go covers the kube-proxy and the users an administrator keeps out:
// it reads the policy document itself, so a blocked user and
// one whose seat was freed are refused and lose their open watches while their
// lease is still alive — ending it is a second write that may fail — and are
// served again when the document lets them.
package kubeaccess

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// withAccess is allKubectl with an access section.
func withAccess(section string) string {
	return strings.TrimSuffix(allKubectl, "}") + `,"access":` + section + `}`
}

func TestProxy_KeepsOutBlockedUsersAndThoseWhoseSeatWasFreed(t *testing.T) {
	until := time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339)
	for name, tc := range map[string]struct {
		section string
		admin   bool
		reason  string
		message string
	}{
		"blocked":                          {`{"blocked":{" Alice@Example.com":{}}}`, false, RefusedBlocked, msgBlocked},
		"an administrator, blocked":        {`{"blocked":{"alice@example.com":{}}}`, true, RefusedBlocked, msgBlocked},
		"the seat freed":                   {`{"released":{"alice@example.com":{"until":"` + until + `"}}}`, false, RefusedSeatFreed, fmt.Sprintf(msgSeatFreedFmt, 5)},
		"an administrator, the seat freed": {`{"released":{"alice@example.com":{"until":"` + until + `"}}}`, true, RefusedSeatFreed, fmt.Sprintf(msgSeatFreedFmt, 5)},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, RegistryLimits{})
			h.proxy.opts.IsAdmin = func([]string) bool { return tc.admin }
			withSetup(h, staticMembers())
			watch := openWatch(t, h)

			// Somebody else's block closes nothing of hers.
			h.policy.set(withAccess(`{"blocked":{"bob@example.com":{}}}`))
			h.proxy.PolicyChanged()
			select {
			case <-watch:
				t.Fatal("the watch ended with another user's block")
			case <-time.After(150 * time.Millisecond):
			}

			h.policy.set(withAccess(tc.section))
			h.proxy.PolicyChanged()
			waitEnded(t, watch, name)
			hits, counted := h.api.hits.Load(), testutil.ToFloat64(Refusals.WithLabelValues(tc.reason))
			resp := h.request(t, http.MethodGet, "prod", "/api", nil)
			code, message := statusOf(t, resp)
			if code != http.StatusForbidden || message != tc.message || !strings.Contains(resp.Header.Get("Warning"), tc.message) {
				t.Errorf("status %d, message %q, warning %q", code, message, resp.Header.Get("Warning"))
			}
			if h.api.hits.Load() != hits {
				t.Error("the request reached the cluster")
			}
			if got := testutil.ToFloat64(Refusals.WithLabelValues(tc.reason)) - counted; got != 1 {
				t.Errorf("%s counted %v times, want 1", tc.reason, got)
			}
			if code, _ := statusOf(t, setupGet(t, h, "kubeconfig", "", h.token)); code != http.StatusForbidden {
				t.Errorf("the kubeconfig: %d", code)
			}

			h.policy.set(allKubectl)
			if code, _ := statusOf(t, h.request(t, http.MethodGet, "prod", "/api", nil)); code != http.StatusOK {
				t.Errorf("after the document lets her in: %d", code)
			}
		})
	}
}

func TestProxy_AHoldThatEndedKeepsNobodyOut(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	h.policy.set(withAccess(`{"released":{"alice@example.com":{"until":"2026-01-01T00:00:00Z"}}}`))
	if code, _ := statusOf(t, h.request(t, http.MethodGet, "prod", "/api", nil)); code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
}
