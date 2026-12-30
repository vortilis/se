// guard_test.go verifies the wire guard: exactly the expected impersonation,
// never an extra one nor one in another spelling, never the caller's hub
// token, Authorization present for a token cluster and absent for a
// certificate one, and no request at all without an expectation in its
// context.
package kubeaccess

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

type countingTransport struct{ calls int }

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.calls++
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
}

func TestGuard_AllowsOnlyTheExpectedHeaders(t *testing.T) {
	hub := "vpt_0123456789abcdef0123_secret"
	expectation := wireExpectation{user: "alice", groups: []string{"vorpilot:dev"}, tokenAuth: true, hubToken: hub}
	good := func() http.Header {
		return http.Header{
			"Impersonate-User":  {"alice"},
			"Impersonate-Group": {"vorpilot:dev"},
			"Authorization":     {"Bearer cluster-sa-token"},
		}
	}
	cases := map[string]struct {
		mutate func(http.Header)
		expect wireExpectation
		allow  bool
	}{
		"expected":         {func(http.Header) {}, expectation, true},
		"other user":       {func(h http.Header) { h.Set("Impersonate-User", "admin") }, expectation, false},
		"two users":        {func(h http.Header) { h.Add("Impersonate-User", "admin") }, expectation, false},
		"no impersonation": {func(h http.Header) { h.Del("Impersonate-User") }, expectation, false},
		"extra group":      {func(h http.Header) { h.Add("Impersonate-Group", "system:masters") }, expectation, false},
		"missing group":    {func(h http.Header) { h.Del("Impersonate-Group") }, expectation, false},
		"uid":              {func(h http.Header) { h.Set("Impersonate-Uid", "0") }, expectation, false},
		"extra":            {func(h http.Header) { h.Set("Impersonate-Extra-Scopes", "x") }, expectation, false},
		// The underscore spelling, as a server that reads _ and - alike would take it.
		"underscore user":  {func(h http.Header) { h["Impersonate_user"] = []string{"admin"} }, expectation, false},
		"underscore group": {func(h http.Header) { h["Impersonate_Group"] = []string{"system:masters"} }, expectation, false},
		"underscore uid":   {func(h http.Header) { h["Impersonate_uid"] = []string{"0"} }, expectation, false},
		"underscore extra": {func(h http.Header) { h["Impersonate_extra_scopes"] = []string{"x"} }, expectation, false},
		"underscore other": {func(h http.Header) { h["X_custom"] = []string{"x"} }, expectation, true},
		"lowercase group":  {func(h http.Header) { h["impersonate-group"] = []string{"system:masters"} }, expectation, false},
		"lowercase auth":   {func(h http.Header) { h["authorization"] = []string{"Bearer other"} }, expectation, false},
		"hub token":        {func(h http.Header) { h.Set("Authorization", "Bearer "+hub) }, expectation, false},
		"any vpt token":    {func(h http.Header) { h.Set("Authorization", "Bearer vpt_other") }, expectation, false},
		"two credentials":  {func(h http.Header) { h.Add("Authorization", "Bearer other") }, expectation, false},
		"token missing":    {func(h http.Header) { h.Del("Authorization") }, expectation, false},
		"empty user expected": {func(h http.Header) { h.Set("Impersonate-User", "") },
			wireExpectation{user: "", groups: []string{"vorpilot:dev"}, tokenAuth: true}, false},
		"certificate cluster, no Authorization": {func(h http.Header) { h.Del("Authorization") },
			wireExpectation{user: "alice", groups: []string{"vorpilot:dev"}}, true},
		"certificate cluster, Authorization present": {func(http.Header) {},
			wireExpectation{user: "alice", groups: []string{"vorpilot:dev"}}, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			next := &countingTransport{}
			header := good()
			tc.mutate(header)
			req, _ := http.NewRequestWithContext(withWireExpectation(context.Background(), tc.expect), http.MethodGet, "https://cluster/api", nil)
			req.Header = header
			_, err := guardTransport{next: next}.RoundTrip(req)
			if tc.allow != (err == nil) || tc.allow != (next.calls == 1) {
				t.Fatalf("err=%v calls=%d, want allow=%v", err, next.calls, tc.allow)
			}
			if !tc.allow && !errors.Is(err, errGuardRefused) {
				t.Fatalf("refusal error = %v", err)
			}
		})
	}
}

func TestGuard_RefusesWithoutAnExpectation(t *testing.T) {
	next := &countingTransport{}
	req, _ := http.NewRequest(http.MethodGet, "https://cluster/api", nil)
	req.Header.Set("Impersonate-User", "alice")
	req.Header.Set("Authorization", "Bearer cluster")
	if _, err := (guardTransport{next: next}).RoundTrip(req); !errors.Is(err, errGuardRefused) || next.calls != 0 {
		t.Fatalf("request without an expectation sent: %v", err)
	}
}
