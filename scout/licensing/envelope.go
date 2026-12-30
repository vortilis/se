// envelope.go parses the PEM envelope of a license file.
// Format: PEM markers wrapping base64-encoded JSON envelope.
// Structure after base64 decode: {"enc": "<base64(payload_json)>", "sig": "<base64(signature)>", "alg": "base64+ed25519"}
package licensing

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// PEM envelope markers + algorithm.
const (
	pemBegin    = "-----BEGIN LICENSE FILE-----"
	pemEnd      = "-----END LICENSE FILE-----"
	expectedAlg = "base64+ed25519"
)

// Envelope represents the JSON structure inside a license file.
type Envelope struct {
	Enc string `json:"enc"` // base64-encoded payload JSON
	Sig string `json:"sig"` // base64-encoded Ed25519 signature
	Alg string `json:"alg"` // algorithm: "base64+ed25519"
}

// ParseEnvelope extracts the JSON envelope from the content of a license file.
// The content between PEM markers is base64-encoded JSON, on one line or several.
func ParseEnvelope(pemData []byte) (*Envelope, error) {
	content := string(pemData)

	_, afterBegin, found := strings.Cut(content, pemBegin)
	if !found {
		return nil, errors.New("missing PEM begin marker")
	}

	// Only an end marker after the begin marker closes the envelope.
	body, _, found := strings.Cut(afterBegin, pemEnd)
	if !found {
		return nil, errors.New("missing PEM end marker")
	}

	// Remove whitespace/newlines (base64 may be multi-line)
	encoded := strings.TrimSpace(body)
	encoded = strings.ReplaceAll(encoded, "\n", "")
	encoded = strings.ReplaceAll(encoded, "\r", "")

	// Base64 decode to get JSON envelope
	jsonBytes, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("base64 decode license envelope: %w", err)
	}

	var env Envelope
	if err := json.Unmarshal(jsonBytes, &env); err != nil {
		return nil, fmt.Errorf("unmarshal license envelope JSON: %w", err)
	}

	return &env, nil
}

// verifyEnvelopeSignature checks the Ed25519 signature of an Envelope: the signed
// message is "license/" + Enc.
func verifyEnvelopeSignature(pub ed25519.PublicKey, env *Envelope) error {
	if env.Alg != expectedAlg {
		return fmt.Errorf("unexpected algorithm %q, want %q", env.Alg, expectedAlg)
	}

	sigBytes, err := base64.StdEncoding.DecodeString(env.Sig)
	if err != nil {
		return fmt.Errorf("decode signature base64: %w", err)
	}

	message := []byte("license/" + env.Enc)
	if !ed25519.Verify(pub, message, sigBytes) {
		return fmt.Errorf("Ed25519 signature verification failed")
	}

	return nil
}
