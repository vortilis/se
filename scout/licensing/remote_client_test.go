// remote_client_test.go covers the license-platform transport:
// per-endpoint request shape + the unified error mapping (429->transient, other
// 4xx->PermanentError, 5xx->transient), the deactivate no-license 200 exemption,
// the "empty license 200 = drift" guard on license-returning calls. Uses httptest —
// no network.
package licensing

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/fingerprint"
	"vortilis.com/vorpilot/internal/version"
)

// newTestRemoteClient spins an httptest.Server whose handler is `h`, and returns
// a remoteClient pointed at it plus a cleanup-registered server.
func newTestRemoteClient(t *testing.T, h http.HandlerFunc) *remoteClient {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return newRemoteClient(srv.URL, 5*time.Second)
}

// writeJSON is a tiny handler helper.
func writeJSON(w http.ResponseWriter, status int, body map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// IsPermanentError reports a refusal of the platform that is not worth a retry.
func IsPermanentError(err error) bool {
	var permanent *PermanentError
	return errors.As(err, &permanent)
}

// Every request carries a nonce of its own in the shape the platform accepts and the hub's
// version.
func TestRemoteClient_EveryRequestCarriesItsOwnNonce(t *testing.T) {
	platformShape := regexp.MustCompile(`^[A-Za-z0-9+/_=-]{1,64}$`)
	seen := map[string]string{}
	c := newTestRemoteClient(t, func(w http.ResponseWriter, r *http.Request) {
		nonce := r.Header.Get("X-Vtl-Nonce")
		if !platformShape.MatchString(nonce) {
			t.Errorf("%s: nonce %q is not one the platform accepts", r.URL.Path, nonce)
		}
		if other, dup := seen[nonce]; dup {
			t.Errorf("%s and %s shared a nonce", r.URL.Path, other)
		}
		seen[nonce] = r.URL.Path
		if got := r.Header.Get("X-Vtl-Version"); got != version.Version {
			t.Errorf("%s: version %q, want %q", r.URL.Path, got, version.Version)
		}
		writeJSON(w, http.StatusOK, map[string]any{"license": "PEM"})
	})

	ctx, fp := context.Background(), testVector("fp")
	calls := map[string]func() error{
		"validate":   func() error { _, err := c.validate(ctx, "k", fp, nil); return err },
		"activate":   func() error { _, err := c.activate(ctx, "k", fp, nil); return err },
		"deactivate": func() error { return c.deactivate(ctx, "k", fp, nil) },
		"free-key":   func() error { _, err := c.freeKey(ctx, fp, "3.0"); return err },
	}
	for name, call := range calls {
		if err := call(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(seen) != len(calls) {
		t.Errorf("%d distinct nonces for %d requests", len(seen), len(calls))
	}
}

// TestRemoteClient_Unauthorized_IsTransient verifies a 401 maps to a transient error, NOT
// a PermanentError: it is no verdict on the license and must not force StateInvalid.
func TestRemoteClient_Unauthorized_IsTransient(t *testing.T) {
	c := newTestRemoteClient(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "signature_invalid"})
	})
	_, err := c.validate(context.Background(), "k", testVector("fp"), nil)
	if err == nil {
		t.Fatal("expected error on 401")
	}
	if IsPermanentError(err) {
		t.Errorf("401 must be transient, got PermanentError: %v", err)
	}
}

// The previous-scheme vector is the client half of the version bridge.
// Both halves of the contract matter and neither is visible from Go alone — the
// platform reads raw JSON, so these assertions are on the bytes.
func TestRemoteClient_FingerprintVectorPrevOnTheWire(t *testing.T) {
	captureBody := func(t *testing.T, got *map[string]any) func(http.ResponseWriter, *http.Request) {
		t.Helper()
		return func(w http.ResponseWriter, r *http.Request) {
			if err := json.NewDecoder(r.Body).Decode(got); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			writeJSON(w, 200, map[string]any{"success": true, "license": "PEM"})
		}
	}

	// ⚠️ The KEY must be absent, not present-and-empty. encoding/json ignores
	// omitempty on structs, so a value-typed field would ship {"v":0,"s":null} from
	// every non-bridge build — leaving the platform to tell "absent" from "empty".
	t.Run("the key is absent entirely outside a bridge build", func(t *testing.T) {
		var body map[string]any
		c := newTestRemoteClient(t, captureBody(t, &body))

		if _, err := c.validate(context.Background(), "k", testVector("fp"), nil); err != nil {
			t.Fatalf("validate: %v", err)
		}
		if _, present := body["fingerprintVectorPrev"]; present {
			t.Errorf("fingerprintVectorPrev is present as %v; the key must not be emitted at all",
				body["fingerprintVectorPrev"])
		}
		if _, present := body["fingerprintVector"]; !present {
			t.Error("fingerprintVector is missing — the current identity must always travel")
		}
	})

	t.Run("a bridge build sends both vectors", func(t *testing.T) {
		var body map[string]any
		c := newTestRemoteClient(t, captureBody(t, &body))

		prev := fingerprint.Vector{
			Version: fingerprint.FPVersionPrev,
			Signals: map[string]string{fingerprint.SigClusterUID: "old-hash"},
		}
		if _, err := c.validate(context.Background(), "k", testVector("fp"), &prev); err != nil {
			t.Fatalf("validate: %v", err)
		}

		raw, ok := body["fingerprintVectorPrev"].(map[string]any)
		if !ok {
			t.Fatalf("fingerprintVectorPrev = %v, want an object", body["fingerprintVectorPrev"])
		}
		if v, _ := raw["v"].(float64); int(v) != fingerprint.FPVersionPrev {
			t.Errorf("prev v = %v, want %d", raw["v"], fingerprint.FPVersionPrev)
		}
		signals, _ := raw["s"].(map[string]any)
		if signals[fingerprint.SigClusterUID] != "old-hash" {
			t.Errorf("prev signals = %v, want the previous-scheme hash", signals)
		}
	})

	// Every call about a key carries it; the free key takes the current identity only
	// (TestRemoteClient_FreeKey).
	t.Run("every call about a key carries the field", func(t *testing.T) {
		prev := fingerprint.Vector{Version: fingerprint.FPVersionPrev, Signals: map[string]string{fingerprint.SigClusterUID: "old"}}
		fp := testVector("fp")

		calls := map[string]func(c *remoteClient) error{
			"/validate":   func(c *remoteClient) error { _, e := c.validate(context.Background(), "k", fp, &prev); return e },
			"/activate":   func(c *remoteClient) error { _, e := c.activate(context.Background(), "k", fp, &prev); return e },
			"/deactivate": func(c *remoteClient) error { return c.deactivate(context.Background(), "k", fp, &prev) },
		}

		for path, call := range calls {
			t.Run(path, func(t *testing.T) {
				var body map[string]any
				c := newTestRemoteClient(t, captureBody(t, &body))
				if err := call(c); err != nil {
					t.Fatalf("%s: %v", path, err)
				}
				if _, present := body["fingerprintVectorPrev"]; !present {
					t.Errorf("%s does not carry fingerprintVectorPrev; got keys %v", path, body)
				}
			})
		}
	})
}

func TestRemoteClient_Validate(t *testing.T) {
	t.Run("success returns PEM + asserts request", func(t *testing.T) {
		c := newTestRemoteClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/validate" {
				t.Errorf("path = %q, want /validate", r.URL.Path)
			}
			var body validateReq
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			// The wire contract: the identity travels as fingerprintVector, and there
			// must be no scalar `fingerprint` key — the platform author mirrors
			// whatever we actually send.
			if body.Key != "k1" {
				t.Errorf("body.Key = %q, want k1", body.Key)
			}
			if body.FingerprintVector.Version != fingerprint.FPVersion {
				t.Errorf("vector version = %d, want %d", body.FingerprintVector.Version, fingerprint.FPVersion)
			}
			if got, want := body.FingerprintVector.Signals["cluster_uid"], testVector("fp1").Signals[fingerprint.SigClusterUID]; got != want {
				t.Errorf("vector cluster_uid = %q, want %q", got, want)
			}
			writeJSON(w, 200, map[string]any{"success": true, "license": "PEM-DATA"})
		})
		pem, err := c.validate(context.Background(), "k1", testVector("fp1"), nil)
		if err != nil {
			t.Fatalf("validate: %v", err)
		}
		if string(pem.PEM) != "PEM-DATA" {
			t.Errorf("pem = %q, want PEM-DATA", pem.PEM)
		}
	})

	t.Run("200 empty license is drift (transient, not nil)", func(t *testing.T) {
		c := newTestRemoteClient(t, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 200, map[string]any{"success": true})
		})
		pem, err := c.validate(context.Background(), "k", testVector("fp"), nil)
		if err == nil {
			t.Fatal("empty-license 200: want transient error, got nil")
		}
		if IsPermanentError(err) {
			t.Errorf("empty-license 200: want transient, got PermanentError: %v", err)
		}
		if pem.PEM != nil {
			t.Errorf("empty-license 200: want nil pem, got %q", pem.PEM)
		}
	})

	t.Run("404 invalid_key is PermanentError with message round-trip", func(t *testing.T) {
		c := newTestRemoteClient(t, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 404, map[string]any{"error": "invalid_key", "message": "License is not active"})
		})
		_, err := c.validate(context.Background(), "k", testVector("fp"), nil)
		perr, ok := err.(*PermanentError)
		if !ok {
			t.Fatalf("404: want *PermanentError, got %T (%v)", err, err)
		}
		if perr.StatusCode != 404 || perr.Message != "License is not active" || !perr.IsVerdict() {
			t.Errorf("404: got %+v, want {404, invalid_key, \"License is not active\"}, a verdict", *perr)
		}
	})

	t.Run("403 machine_mismatch is PermanentError", func(t *testing.T) {
		c := newTestRemoteClient(t, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 403, map[string]any{"error": "machine_mismatch", "message": "This license is in use on another hub."})
		})
		if _, err := c.validate(context.Background(), "k", testVector("fp"), nil); !IsPermanentError(err) {
			t.Errorf("403 machine_mismatch: want PermanentError, got %v", err)
		}
	})

	t.Run("5xx is transient (not permanent)", func(t *testing.T) {
		c := newTestRemoteClient(t, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 500, map[string]any{"error": "internal_error", "message": "internal error"})
		})
		_, err := c.validate(context.Background(), "k", testVector("fp"), nil)
		if err == nil || IsPermanentError(err) {
			t.Errorf("5xx: want transient error, got %v (permanent=%v)", err, IsPermanentError(err))
		}
	})

	t.Run("429 is transient (regression guard — must not invalidate over a throttle)", func(t *testing.T) {
		c := newTestRemoteClient(t, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 429, map[string]any{"error": "rate_limited", "message": "slow down"})
		})
		_, err := c.validate(context.Background(), "k", testVector("fp"), nil)
		if err == nil || IsPermanentError(err) {
			t.Errorf("429: want transient error, got %v (permanent=%v)", err, IsPermanentError(err))
		}
	})
}

func TestRemoteClient_Activate(t *testing.T) {
	t.Run("success returns PEM; the key and the hub's ID are all it sends", func(t *testing.T) {
		c := newTestRemoteClient(t, func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body) != 2 || body["key"] != "k" || body["fingerprintVector"] == nil {
				t.Errorf("sent %v", body) // the License Key Terms and the Legal page list it
			}
			writeJSON(w, 200, map[string]any{"success": true, "license": "PEM", "reactivated": true})
		})
		pem, err := c.activate(context.Background(), "k", testVector("fp"), nil)
		if err != nil || string(pem.PEM) != "PEM" {
			t.Fatalf("activate: pem=%q err=%v", pem.PEM, err)
		}
	})

	t.Run("404 invalid_key is PermanentError", func(t *testing.T) {
		c := newTestRemoteClient(t, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 404, map[string]any{"error": "invalid_key", "message": "License key not found"})
		})
		if _, err := c.activate(context.Background(), "k", testVector("fp"), nil); !IsPermanentError(err) {
			t.Errorf("404: want PermanentError, got %v", err)
		}
	})

	t.Run("422 seats_full is PermanentError", func(t *testing.T) {
		c := newTestRemoteClient(t, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 422, map[string]any{"error": "seats_full", "message": "All activation slots are in use"})
		})
		_, err := c.activate(context.Background(), "k", testVector("fp"), nil)
		if !IsPermanentError(err) {
			t.Errorf("422: want PermanentError, got %v", err)
		}
	})
}

func TestRemoteClient_Deactivate(t *testing.T) {
	t.Run("200 {success:true} with no license succeeds", func(t *testing.T) {
		c := newTestRemoteClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/deactivate" {
				t.Errorf("path = %q, want /deactivate", r.URL.Path)
			}
			writeJSON(w, 200, map[string]any{"success": true}) // NO license field
		})
		if err := c.deactivate(context.Background(), "k", testVector("fp"), nil); err != nil {
			t.Errorf("deactivate 200 no-license: want nil, got %v", err)
		}
	})

	t.Run("404 is PermanentError", func(t *testing.T) {
		c := newTestRemoteClient(t, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 404, map[string]any{"error": "invalid_key", "message": "License key not found"})
		})
		if err := c.deactivate(context.Background(), "k", testVector("fp"), nil); !IsPermanentError(err) {
			t.Errorf("404: want PermanentError, got %v", err)
		}
	})
}

// The free-key request carries the hub's identity and the version of the terms and nothing else:
// what the License Key Terms list is exactly what goes on the wire.
func TestRemoteClient_FreeKey(t *testing.T) {
	t.Run("sends the identity and the terms version only", func(t *testing.T) {
		c := newTestRemoteClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/free-key" {
				t.Errorf("path = %q, want /free-key", r.URL.Path)
			}
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			if len(body) != 2 || body["fingerprintVector"] == nil || body["termsVersion"] != "3.0" {
				t.Errorf("body = %v, want fingerprintVector and termsVersion only", body)
			}
			writeJSON(w, 200, map[string]any{"success": true, "license": "FREE-PEM"})
		})
		res, err := c.freeKey(context.Background(), testVector("fp"), "3.0")
		if err != nil || string(res.PEM) != "FREE-PEM" || res.Nonce == "" {
			t.Fatalf("freeKey: %+v, err %v; want the certificate with its nonce", res, err)
		}
	})

	t.Run("a refusal carries the platform's words", func(t *testing.T) {
		c := newTestRemoteClient(t, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 403, map[string]any{"error": "free_keys_closed", "message": "Free keys are no longer issued."})
		})
		_, err := c.freeKey(context.Background(), testVector("fp"), "3.0")
		perr, ok := err.(*PermanentError)
		if !ok || perr.Code != "free_keys_closed" || perr.Message != "Free keys are no longer issued." {
			t.Fatalf("err = %#v", err)
		}
		if perr.IsVerdict() {
			t.Error("a refused request for a key says nothing about the license the hub holds")
		}
	})
}

// TestRemoteClient_ContextCancelled verifies a cancelled context surfaces as a
// transient error (NOT a PermanentError) — offline-grace correctness depends on a
// cancellation/timeout never being misclassified as a hard verdict.
func TestRemoteClient_ContextCancelled(t *testing.T) {
	c := newTestRemoteClient(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"success": true, "license": "PEM"})
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel before the call
	_, err := c.validate(ctx, "k", testVector("fp"), nil)
	if err == nil {
		t.Fatal("cancelled ctx: want error, got nil")
	}
	if IsPermanentError(err) {
		t.Errorf("cancelled ctx: want transient, got PermanentError: %v", err)
	}
}

// A non-JSON 4xx body (a proxy's or the CDN's page) is named as somebody else's answer with its
// status, not quoted: the administrator reads the message.
func TestRemoteClient_NonJSONErrorIsNotQuoted(t *testing.T) {
	c := newTestRemoteClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		_, _ = w.Write([]byte("<html>Bad Request</html>"))
	})
	_, err := c.validate(context.Background(), "k", testVector("fp"), nil)
	perr, ok := err.(*PermanentError)
	if !ok {
		t.Fatalf("non-JSON 400: want *PermanentError, got %T (%v)", err, err)
	}
	if !strings.Contains(perr.Message, "(400)") || !strings.Contains(perr.Message, "not the platform's") || strings.Contains(perr.Message, "<html>") {
		t.Errorf("non-JSON 400: message = %q, want the status and whose answer it is, without the page", perr.Message)
	}
	if perr.IsVerdict() {
		t.Error("a body that is not the platform's must not count as its verdict")
	}
}
