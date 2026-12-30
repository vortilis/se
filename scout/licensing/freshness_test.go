// freshness_test.go covers the nonce check that separates "the platform signed this" from
// "the platform signed this FOR ME, JUST NOW".
//
// The distinction is the whole point: verifying an Ed25519 signature establishes only that
// the certificate was genuine at some point.
package licensing

import (
	"context"
	"net/http"
	"testing"
)

// onlineCert is a certificate with an online path — the only kind whose freshness can be
// judged at all. TTL is not decoration here: a zero TTL means air-gapped, which the
// predicate passes unconditionally, so a fixture that forgets it tests nothing.
func onlineCert(nonce string) *LicenseData {
	return &LicenseData{TTL: 3600, Nonce: nonce}
}

func TestAnswersRequest(t *testing.T) {
	cases := []struct {
		name   string
		sent   string
		cert   *LicenseData
		want   bool
		reason string
	}{
		{
			name: "the certificate answers the request we sent",
			sent: "nonce-a", cert: onlineCert("nonce-a"), want: true,
		},
		{
			name: "a certificate minted for a different request is refused",
			sent: "nonce-a", cert: onlineCert("nonce-b"), want: false,
			reason: "this is the replay: genuine, signed, and not an answer to this call",
		},
		{
			name: "an online certificate carrying no nonce is refused",
			sent: "nonce-a", cert: onlineCert(""), want: false,
			reason: "the platform always stamps the nonce",
		},
		{
			name: "an air-gapped certificate is exempt",
			sent: "nonce-a", cert: &LicenseData{TTL: 0}, want: true,
			reason: "it is issued for a quoted HWID — it answers no request by construction " +
				"and never will",
		},
		{
			name: "a result without a nonce proves nothing",
			sent: "", cert: onlineCert("nonce-a"), want: false,
			reason: "every request carries a nonce, so a result without one did not come from a request",
		},
		{
			name: "a nil certificate is somebody else's error",
			sent: "nonce-a", cert: nil, want: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := PlatformResult{Nonce: tc.sent}.Answers(tc.cert)
			if got != tc.want {
				t.Errorf("Answers() = %v, want %v. %s", got, tc.want, tc.reason)
			}
		})
	}
}

// The nonce the caller will compare against must be the nonce that actually went on the
// wire. Otherwise every check would compare two unrelated values and the control would
// reject every genuine response — a self-inflicted outage rather than a defense.
func TestCertificateCall_ReportsTheNonceOnTheWire(t *testing.T) {
	var sentNonce string
	c := newTestRemoteClient(t, func(w http.ResponseWriter, r *http.Request) {
		sentNonce = r.Header.Get(hdrNonce)
		writeJSON(w, 200, map[string]any{"success": true, "license": "PEM"})
	})

	result, err := c.validate(context.Background(), "k", testVector("fp"), nil)
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	if sentNonce == "" {
		t.Fatal("no nonce reached the wire")
	}
	if result.Nonce != sentNonce {
		t.Errorf("result.Nonce = %q but the wire carried %q — the caller would compare "+
			"against a value the platform never saw", result.Nonce, sentNonce)
	}
}

// Two calls must not share a nonce, or a single captured response would answer forever.
func TestCertificateCall_NonceIsPerCall(t *testing.T) {
	c := newTestRemoteClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"success": true, "license": "PEM"})
	})

	first, err := c.validate(context.Background(), "k", testVector("fp"), nil)
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	second, err := c.validate(context.Background(), "k", testVector("fp"), nil)
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	if first.Nonce == second.Nonce {
		t.Error("two calls shared a nonce — one captured response would answer both")
	}
}
