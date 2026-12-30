// remote_client.go is the HTTP transport for the license platform's
// /license/* surface. Every endpoint answers in one shape:
// { success, license:<plain PEM>, expires_at, error, message, … }.
//
// Error mapping (shared by all endpoints): 429 -> transient (respect the platform
// rate-limit — never invalidate a license over a throttle); 401 -> transient
// (the platform refusing access = infra, not a license verdict); other 4xx ->
// PermanentError, which ends a license only with a code the platform uses for that
// (PermanentError.IsVerdict); 5xx / network / decode -> transient (offline grace).
//
// Requests are not signed: a hub built from the source knows no secret
// shared with the platform. Each carries a nonce of its own, X-Vtl-Nonce, which the platform
// puts into the certificate it signs; Answers below is what checks it. Each also carries the
// hub's version, X-Vtl-Version, so that the project knows which versions are in use: nothing
// depends on it.
package licensing

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/fingerprint"
	"vortilis.com/vorpilot/internal/version"
)

// remoteClient talks to the license-platform universal /license/* surface.
type remoteClient struct {
	baseURL    string // platform base, e.g. https://api.vortilis.com/license
	httpClient *http.Client
}

// hdrNonce carries the request's nonce; the platform accepts up to 64 base64 characters.
const hdrNonce = "X-Vtl-Nonce"

// HeaderVersion carries the hub's version.
const HeaderVersion = "X-Vtl-Version"

// newNonce returns base64 of 16 random bytes. rand.Read never returns an error: it stops
// the process when the system has no randomness.
func newNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// defaultRequestTimeout is applied when a non-positive timeout is passed, so a
// mis-wired caller can't create a no-timeout client that would block a validation
// goroutine indefinitely on a hung platform connection (which would defeat the
// offline-grace classification — the call must return to be judged transient).
const defaultRequestTimeout = 30 * time.Second

// newRemoteClient builds a remoteClient. baseURL is the platform base; the client
// appends the per-endpoint path (e.g. /validate). A non-positive timeout is
// floored to defaultRequestTimeout.
func newRemoteClient(baseURL string, timeout time.Duration) *remoteClient {
	if timeout <= 0 {
		timeout = defaultRequestTimeout
	}
	return &remoteClient{baseURL: baseURL, httpClient: &http.Client{Timeout: timeout}}
}

// platformResponse decodes only the fields of the uniform license-platform JSON
// body (full wire shape in the file header) that scout actually reads: License
// (plain PEM). HTTP 200 is the success
// signal (the wire `success` is redundant); non-200 error/message extraction
// happens in doRequest against its own envelope; the expiry/days_left/extended
// echoes are authoritative INSIDE the signed PEM payload, never trusted from
// this unsigned body.
type platformResponse struct {
	License string `json:"license,omitempty"`

	// nonce is the one the request carried, set by doRequest; it is no part of the body.
	nonce string
}

// The bodies of the requests to the platform.
//
// The hub's identity travels as `fingerprintVector` (a schema version plus name→hash
// map, see fingerprint); the scalar DisplayID is derived from it and never goes on the
// wire.
//
// fingerprintVectorPrev carries the SAME hub under the previous identity scheme,
// present only in a bridge build (fingerprint/scheme.go). The platform does not read it
// today.
//
// ⚠️ It MUST be a pointer. encoding/json ignores omitempty on structs, so a value
// field would ship `{"v":0,"s":null}` on every request from every non-bridge build,
// leaving the platform to distinguish "absent" from "present but empty".
type validateReq struct {
	Key                   string              `json:"key"`
	FingerprintVector     fingerprint.Vector  `json:"fingerprintVector"`
	FingerprintVectorPrev *fingerprint.Vector `json:"fingerprintVectorPrev,omitempty"`
}
type deactivateReq struct {
	Key                   string              `json:"key"`
	FingerprintVector     fingerprint.Vector  `json:"fingerprintVector"`
	FingerprintVectorPrev *fingerprint.Vector `json:"fingerprintVectorPrev,omitempty"`
}
type activateReq struct {
	Key                   string              `json:"key"`
	FingerprintVector     fingerprint.Vector  `json:"fingerprintVector"`
	FingerprintVectorPrev *fingerprint.Vector `json:"fingerprintVectorPrev,omitempty"`
}

// freeKeyReq is all a hub sends for a free key: its identity and the terms the admin accepted.
// No host name, no email, no previous identity.
type freeKeyReq struct {
	FingerprintVector fingerprint.Vector `json:"fingerprintVector"`
	TermsVersion      string             `json:"termsVersion"`
}

// PlatformResult pairs a minted certificate with the nonce of the request it answered.
//
// The pairing is the point. A certificate proves only that the platform signed it at some
// time; the nonce proves it answered THIS call. Returned together so a caller cannot check
// one while acting on the other.
//
// Nonce is the value that went on the wire and that the platform was asked to echo.
type PlatformResult struct {
	PEM   []byte
	Nonce string
}

// Answers reports whether cert is an answer to THIS call, rather than a genuine older
// certificate replayed at us.
//
// It exists because verifying a signature establishes only that the platform signed the
// certificate at SOME point. The nonce lives inside the signature, so it says which call
// the certificate answers.
//
// A method on the result rather than a free function taking two strings, because the pair
// is the whole point: the nonce that was SENT and the certificate that came back have to be
// judged together, and separating them is how a later refactor would check one while acting
// on the other.
//
// The nonce is REQUIRED on an online path: the platform always stamps it.
//
// Only an air-gapped certificate (TTL == 0) passes without one. It answers no request by
// construction — it is issued for a quoted HWID — and never will. The guard lives HERE
// rather than resting on the validators returning early on TTL == 0: a rule that depends
// on every caller remembering it is a rule with a hole waiting for the next caller.
func (r PlatformResult) Answers(cert *LicenseData) bool {
	if cert == nil || cert.TTL == 0 {
		return true
	}
	return cert.Nonce == r.Nonce
}

// FreshnessFailure explains why cert failed Answers, in terms an operator can act on. The
// two causes call for different responses: no nonce at all is the platform's fault and
// affects every hub, a mismatched one means something in between answered with an earlier
// certificate and affects this hub alone.
func (r PlatformResult) FreshnessFailure(cert *LicenseData) string {
	if cert != nil && cert.Nonce == "" {
		return "the licensing platform returned a certificate with no request nonce"
	}
	return "the licensing platform returned a certificate answering a different request"
}

// certificateCall runs a request whose certificate scout later checks for freshness, and
// pairs that certificate with the nonce the platform was asked to echo.
func (c *remoteClient) certificateCall(ctx context.Context, path string, body any) (PlatformResult, error) {
	resp, err := c.doRequest(ctx, path, body)
	if err != nil {
		return PlatformResult{}, err
	}
	pem, err := c.licenseOrDrift(resp)
	if err != nil {
		return PlatformResult{}, err
	}
	return PlatformResult{PEM: pem, Nonce: resp.nonce}, nil
}

// validate: POST /validate. A license over for more than 14 days, or taken away, is a 404
// invalid_key -> a verdict.
func (c *remoteClient) validate(ctx context.Context, key string, fp fingerprint.Vector, prev *fingerprint.Vector) (PlatformResult, error) {
	return c.certificateCall(ctx, "/validate", validateReq{Key: key, FingerprintVector: fp, FingerprintVectorPrev: prev})
}

// activate: POST /activate.
func (c *remoteClient) activate(ctx context.Context, key string, fp fingerprint.Vector, prev *fingerprint.Vector) (PlatformResult, error) {
	return c.certificateCall(ctx, "/activate", activateReq{Key: key, FingerprintVector: fp, FingerprintVectorPrev: prev})
}

// deactivate: POST /deactivate. A 200 is success (the platform returns
// {success:true} with NO license and is idempotent) — do NOT run the
// license-presence guard here.
func (c *remoteClient) deactivate(ctx context.Context, key string, fp fingerprint.Vector, prev *fingerprint.Vector) error {
	_, err := c.doRequest(ctx, "/deactivate", deactivateReq{Key: key, FingerprintVector: fp, FingerprintVectorPrev: prev})
	return err
}

// freeKey: POST /free-key. Issues this hub's free key, or returns the one it already has.
func (c *remoteClient) freeKey(ctx context.Context, fp fingerprint.Vector, termsVersion string) (PlatformResult, error) {
	return c.certificateCall(ctx, "/free-key", freeKeyReq{FingerprintVector: fp, TermsVersion: termsVersion})
}

// licenseOrDrift returns the PEM from a license-returning 200. The platform ALWAYS
// signs + returns a fresh cert on success, so an empty license here is schema drift ->
// transient error (offline grace), never a silent nil.
func (c *remoteClient) licenseOrDrift(resp *platformResponse) ([]byte, error) {
	if resp.License == "" {
		return nil, fmt.Errorf("license-platform returned 200 OK without a license")
	}
	return []byte(resp.License), nil
}

// doRequest POSTs body to baseURL+path and returns the parsed 200 response. It
// does NOT assert license presence (deactivate legitimately returns none) — the
// caller decides. Error mapping: 429 -> transient; other 4xx -> PermanentError;
// 5xx / network / decode -> transient.
func (c *remoteClient) doRequest(ctx context.Context, path string, body any) (*platformResponse, error) {
	jsonBody, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(jsonBody))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	nonce := newNonce()
	req.Header.Set(hdrNonce, nonce)
	req.Header.Set(HeaderVersion, version.Version)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("HTTP request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodySize))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, platformResponseError(resp.StatusCode, respBody)
	}

	apiResp := platformResponse{nonce: nonce}
	if err := json.Unmarshal(respBody, &apiResp); err != nil {
		// Not quoted, for the reason given at platformErrorBody.
		return nil, fmt.Errorf("license-platform API (200)%w", ErrForeignAnswer)
	}
	return &apiResp, nil
}

func platformResponseError(statusCode int, body []byte) error {
	code, msg := platformErrorBody(statusCode, body)
	switch {
	case statusCode == http.StatusTooManyRequests:
		return fmt.Errorf("%s", msg)
	case statusCode == http.StatusUnauthorized:
		return fmt.Errorf("%s", msg)
	case statusCode >= 400 && statusCode < 500:
		return &PermanentError{StatusCode: statusCode, Code: code, Message: msg}
	default:
		return fmt.Errorf("%s", msg)
	}
}

const foreignAnswer = ": the answer is not the platform's, something on the way gave it"

// ErrForeignAnswer is a 200 that is not the platform's: a proxy's or a captive portal's page.
var ErrForeignAnswer = errors.New(foreignAnswer)

// platformErrorBody reads the platform's error code and wording; the code is empty when the
// body is not the platform's. A body that is not JSON is somebody else's page — a proxy's, the
// CDN's — and the message reaches the administrator, so it says that instead of quoting HTML.
func platformErrorBody(statusCode int, body []byte) (code, message string) {
	var response struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	base := fmt.Sprintf("license-platform API error (%d)", statusCode)
	switch {
	case len(body) == 0:
		return "", base
	case json.Unmarshal(body, &response) != nil:
		return "", base + foreignAnswer
	case response.Message != "":
		return response.Error, response.Message
	default:
		return response.Error, fmt.Sprintf("%s: %s", base, snippet(body))
	}
}

// snippet trims a response body to a debug-friendly length for inclusion in
// error messages. Avoids dumping huge HTML pages or megabyte JSON dumps into
// log lines while still surfacing enough context to diagnose wrong-URL,
// malformed-JSON, or unexpected responses.
func snippet(body []byte) string {
	const maxLen = 200
	s := strings.TrimSpace(string(body))
	if len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}
