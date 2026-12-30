// remote_provider_test.go covers RemoteProvider: Parse (wire-provider
// check, plans, internal Provider tag), the nil-client air-gapped guard, and a
// light online-method delegation through httptest.
package licensing

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/buildtier"
)

// signTestPayloadBytes signs raw payload bytes into a PEM with a fresh keypair and
// returns PEM + the matching pubkey. Lets tests inject non-JSON payloads to
// exercise decodePayload's error paths (a validly-signed envelope whose enc
// base64-decodes to garbage).
func signTestPayloadBytes(t *testing.T, payloadBytes []byte) ([]byte, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	enc := base64.StdEncoding.EncodeToString(payloadBytes)
	sig := ed25519.Sign(priv, []byte("license/"+enc))
	env := Envelope{Enc: enc, Sig: base64.StdEncoding.EncodeToString(sig), Alg: expectedAlg}
	envJSON, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	pem := fmt.Sprintf("%s\n%s\n%s\n", pemBegin, base64.StdEncoding.EncodeToString(envJSON), pemEnd)
	return []byte(pem), pub
}

// signTestLicense signs an arbitrary payload into a license PEM with a fresh keypair
// and returns PEM + the matching pubkey.
func signTestLicense(t *testing.T, payload any) ([]byte, ed25519.PublicKey) {
	t.Helper()
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return signTestPayloadBytes(t, payloadJSON)
}

func TestRemoteProvider_Parse_Plans(t *testing.T) {
	cases := map[string]Plan{
		"server-std":  PlanServerStd,
		"server-pro":  PlanServerPro,
		"server-beta": PlanServerBeta,
		// A plan this hub does not take passes through: IsPlanCompatibleWithMode
		// refuses it.
		"another": Plan("another"),
	}
	for wire, want := range cases {
		t.Run(wire, func(t *testing.T) {
			pem, pub := signTestLicense(t, remotePayload{Version: 2, Provider: "polar", Plan: wire})
			p := &RemoteProvider{flavor: ProviderPlatform, publicKey: pub}
			ld, err := p.Parse(pem)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if ld.Plan != want || ld.Provider != ProviderPlatform {
				t.Errorf("Plan = %q, Provider = %q; want %q, %q", ld.Plan, ld.Provider, want, ProviderPlatform)
			}
		})
	}
}

// Device-cap / OIDC-seat split. Driven from RAW JSON, not a remotePayload
// literal: the whole point is how an ABSENT `maxUsers` key decodes, and a struct
// literal cannot express "key missing" distinctly from "zero value".
func TestRemoteProvider_Parse_MaxUsersSplit(t *testing.T) {
	cases := []struct {
		name            string
		json            string
		wantMaxMachines int
		wantMaxUsersNil bool
		wantMaxUsers    int // checked only when wantMaxUsersNil is false
	}{
		{
			// Post-split cert: one cluster (device), many users.
			name:            "explicit maxUsers",
			json:            `{"version":2,"provider":"polar","plan":"server-std","maxSeats":1,"maxUsers":20}`,
			wantMaxMachines: 1,
			wantMaxUsersNil: false,
			wantMaxUsers:    20,
		},
		{
			// The key is absent entirely → nil, so LicenseManager knows to fall
			// back to MaxMachines instead of reporting "unlimited".
			name:            "a certificate without maxUsers",
			json:            `{"version":2,"provider":"polar","plan":"server-std","maxSeats":5}`,
			wantMaxMachines: 5,
			wantMaxUsersNil: true,
		},
		{
			// An explicit 0 means unlimited and MUST decode as a non-nil pointer —
			// otherwise it is indistinguishable from the case above and the license
			// would inherit the number of hubs as its seats.
			name:            "explicit zero is not absent",
			json:            `{"version":2,"provider":"polar","plan":"server-beta","maxSeats":1,"maxUsers":0}`,
			wantMaxMachines: 1,
			wantMaxUsersNil: false,
			wantMaxUsers:    0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pem, pub := signTestPayloadBytes(t, []byte(tc.json))
			p := &RemoteProvider{flavor: ProviderPlatform, publicKey: pub}
			ld, err := p.Parse(pem)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if ld.MaxMachines != tc.wantMaxMachines {
				t.Errorf("MaxMachines = %d, want %d", ld.MaxMachines, tc.wantMaxMachines)
			}
			if tc.wantMaxUsersNil {
				if ld.MaxUsers != nil {
					t.Errorf("MaxUsers = %d, want nil (legacy cert)", *ld.MaxUsers)
				}
				return
			}
			if ld.MaxUsers == nil {
				t.Fatalf("MaxUsers = nil, want %d", tc.wantMaxUsers)
			}
			if *ld.MaxUsers != tc.wantMaxUsers {
				t.Errorf("MaxUsers = %d, want %d", *ld.MaxUsers, tc.wantMaxUsers)
			}
		})
	}
}

func TestRemoteProvider_Parse_Rejects(t *testing.T) {
	t.Run("wrong wire-provider for flavor", func(t *testing.T) {
		pem, pub := signTestLicense(t, remotePayload{Version: 2, Provider: "another", Plan: "server-std"})
		p := &RemoteProvider{flavor: ProviderPlatform, publicKey: pub}
		if _, err := p.Parse(pem); err == nil {
			t.Error("want error for provider mismatch, got nil")
		}
	})

	t.Run("bad version", func(t *testing.T) {
		pem, pub := signTestLicense(t, remotePayload{Version: 9, Provider: "polar", Plan: "server-std"})
		p := &RemoteProvider{flavor: ProviderPlatform, publicKey: pub}
		if _, err := p.Parse(pem); err == nil {
			t.Error("want error for unsupported version, got nil")
		}
	})

	t.Run("v1 is rejected (v2 only)", func(t *testing.T) {
		pem, pub := signTestLicense(t, remotePayload{Version: 1, Provider: "polar", Plan: "server-std"})
		p := &RemoteProvider{flavor: ProviderPlatform, publicKey: pub}
		if _, err := p.Parse(pem); err == nil {
			t.Error("want error: v1 payloads must be rejected (v2-only invariant)")
		}
	})

	t.Run("signature verify fails (wrong key)", func(t *testing.T) {
		pem, _ := signTestLicense(t, remotePayload{Version: 2, Provider: "polar", Plan: "server-std"})
		otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
		p := &RemoteProvider{flavor: ProviderPlatform, publicKey: otherPub}
		if _, err := p.Parse(pem); err == nil {
			t.Error("want signature-verify error, got nil")
		}
	})

	t.Run("malformed envelope", func(t *testing.T) {
		p := &RemoteProvider{flavor: ProviderPlatform, publicKey: nil}
		if _, err := p.Parse([]byte("not a license file")); err == nil {
			t.Error("want envelope-parse error, got nil")
		}
	})

	t.Run("validly-signed but non-JSON payload", func(t *testing.T) {
		// Exercises decodePayload's json.Unmarshal error path: envelope + signature
		// verify fine, but the enc decodes to garbage.
		pem, pub := signTestPayloadBytes(t, []byte("this is not json {{{"))
		p := &RemoteProvider{flavor: ProviderPlatform, publicKey: pub}
		if _, err := p.Parse(pem); err == nil {
			t.Error("want payload-unmarshal error, got nil")
		}
	})
}

// TestRemoteProvider_OnlinePropagatesPermanentError proves the *PermanentError type
// survives through the provider layer (not just the client) — the validators rely
// on IsPermanentError's type assertion to force a hard verdict. A wrap anywhere in
// RemoteProvider would silently break this.
func TestRemoteProvider_OnlinePropagatesPermanentError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(404)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_key", "message": "License is not active"})
	}))
	t.Cleanup(srv.Close)

	p := NewRemoteProvider(ProviderPlatform, nil, srv.URL, 5*time.Second)
	_, err := p.Validate(context.Background(), "k", testVector("fp"), nil)
	if !IsPermanentError(err) {
		t.Errorf("Validate 404 through provider: want PermanentError, got %T (%v)", err, err)
	}
}

func TestRemoteProvider_NilClient_Airgapped(t *testing.T) {
	// Empty baseURL → offline provider: online methods error, Parse still works.
	p := NewRemoteProvider(ProviderPlatform, nil, "", 0)
	ctx := context.Background()

	if _, err := p.Activate(ctx, "k", testVector("fp"), nil); err != errNoRemoteClient {
		t.Errorf("Activate: err = %v, want errNoRemoteClient", err)
	}
	if _, err := p.Validate(ctx, "k", testVector("fp"), nil); err != errNoRemoteClient {
		t.Errorf("Validate: err = %v, want errNoRemoteClient", err)
	}
	if err := p.Deactivate(ctx, "k", testVector("fp"), nil); err != errNoRemoteClient {
		t.Errorf("Deactivate: err = %v, want errNoRemoteClient", err)
	}
	if _, err := p.FreeKey(ctx, testVector("fp"), "3.0"); err != errNoRemoteClient {
		t.Errorf("FreeKey: err = %v, want errNoRemoteClient", err)
	}
}

// TestRemoteProvider_OnlineDelegation proves the provider wires a live transport
// (via NewRemoteProvider's baseURL) through to the platform surface.
func TestRemoteProvider_OnlineDelegation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/validate" {
			t.Errorf("path = %q, want /validate", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "license": "FRESH-PEM"})
	}))
	t.Cleanup(srv.Close)

	p := NewRemoteProvider(ProviderPlatform, nil, srv.URL, 5*time.Second)
	pem, err := p.Validate(context.Background(), "k", testVector("fp"), nil)
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if string(pem.PEM) != "FRESH-PEM" {
		t.Errorf("pem = %q, want FRESH-PEM", pem)
	}
}

// TestPlatformKey_AcceptsItsOwnTierOnly pins the embedded key of each build tier by its
// SHA-256: with another one the hubs refuse every license the platform signs. The fixture was
// signed with the staging platform's real key: a staging build accepts it, a production build
// refuses it. Only the envelope signature is checked; every certificate goes through it,
// whether it came online or as a file.
func TestPlatformKey_AcceptsItsOwnTierOnly(t *testing.T) {
	pub, err := PlatformPublicKey()
	if err != nil {
		t.Fatalf("PlatformPublicKey: %v", err)
	}
	want := map[string]string{
		"production": "36c70329ba907c5b3bf9cd20c632550f750d544da188a8204913b0a47b6fd9da",
		"staging":    "b38bb3adaceedf75b0e58032716e169df0336278060d57cbc11fb9212f91ea2c",
	}[buildtier.Tier]
	if got := fmt.Sprintf("%x", sha256.Sum256(pub)); got != want {
		t.Errorf("the embedded key of a %s build has SHA-256 %s, want %s", buildtier.Tier, got, want)
	}

	env, err := ParseEnvelope(loadTestdataFile(t, "cert_staging_key.pem"))
	if err != nil {
		t.Fatalf("ParseEnvelope: %v", err)
	}
	err = verifyEnvelopeSignature(pub, env)
	if own := buildtier.Tier == "staging"; own != (err == nil) {
		t.Errorf("a %s build and a staging signature: verification says %v", buildtier.Tier, err)
	}
}
