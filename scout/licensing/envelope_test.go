// envelope_test.go tests the parsing of a license file's PEM envelope.
// The content between the PEM markers is base64-encoded JSON.
package licensing

import (
	"encoding/base64"
	"testing"
)

// b64wrap wraps JSON in base64 for PEM content.
func b64wrap(json string) string {
	return base64.StdEncoding.EncodeToString([]byte(json))
}

func TestParseEnvelope_Valid(t *testing.T) {
	inner := `{"enc":"dGVzdA==","sig":"dGVzdA==","alg":"base64+ed25519"}`
	pemData := []byte("-----BEGIN LICENSE FILE-----\n" +
		b64wrap(inner) +
		"\n-----END LICENSE FILE-----\n")

	env, err := ParseEnvelope(pemData)
	if err != nil {
		t.Fatalf("ParseEnvelope: %v", err)
	}
	if env.Enc != "dGVzdA==" {
		t.Errorf("Enc = %q, want %q", env.Enc, "dGVzdA==")
	}
	if env.Sig != "dGVzdA==" {
		t.Errorf("Sig = %q, want %q", env.Sig, "dGVzdA==")
	}
	if env.Alg != "base64+ed25519" {
		t.Errorf("Alg = %q, want %q", env.Alg, "base64+ed25519")
	}
}

func TestParseEnvelope_MissingBeginMarker(t *testing.T) {
	pemData := []byte(b64wrap(`{"enc":"x","sig":"y","alg":"z"}`) + "\n-----END LICENSE FILE-----\n")
	_, err := ParseEnvelope(pemData)
	if err == nil {
		t.Fatal("expected error for missing begin marker")
	}
}

func TestParseEnvelope_MissingEndMarker(t *testing.T) {
	pemData := []byte("-----BEGIN LICENSE FILE-----\n" + b64wrap(`{"enc":"x","sig":"y","alg":"z"}`))
	_, err := ParseEnvelope(pemData)
	if err == nil {
		t.Fatal("expected error for missing end marker")
	}
}

func TestParseEnvelope_EndMarkerBeforeBegin(t *testing.T) {
	const begin, end = "-----BEGIN LICENSE FILE-----\n", "-----END LICENSE FILE-----\n"
	body := b64wrap(`{"enc":"x","sig":"y","alg":"z"}`) + "\n"
	if _, err := ParseEnvelope([]byte(end + begin + body)); err == nil {
		t.Fatal("expected error when nothing closes the envelope")
	}
	if env, err := ParseEnvelope([]byte(end + begin + body + end)); err != nil || env.Enc != "x" {
		t.Fatalf("envelope after a stray end marker: %+v, %v", env, err)
	}
}

func TestParseEnvelope_InvalidBase64(t *testing.T) {
	pemData := []byte("-----BEGIN LICENSE FILE-----\n!!!not-base64!!!\n-----END LICENSE FILE-----\n")
	_, err := ParseEnvelope(pemData)
	if err == nil {
		t.Fatal("expected error for invalid base64")
	}
}

func TestParseEnvelope_InvalidJSON(t *testing.T) {
	pemData := []byte("-----BEGIN LICENSE FILE-----\n" +
		b64wrap("not json") +
		"\n-----END LICENSE FILE-----\n")
	_, err := ParseEnvelope(pemData)
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestParseEnvelope_EmptyContent(t *testing.T) {
	pemData := []byte("-----BEGIN LICENSE FILE-----\n\n-----END LICENSE FILE-----\n")
	_, err := ParseEnvelope(pemData)
	if err == nil {
		t.Fatal("expected error for empty content")
	}
}

func TestParseEnvelope_WithMultilineBase64(t *testing.T) {
	inner := `{"enc":"dGVzdA==","sig":"dGVzdA==","alg":"base64+ed25519"}`
	encoded := b64wrap(inner)
	// Split into 76-char lines, as the platform sends it.
	var lines string
	for i := 0; i < len(encoded); i += 76 {
		end := i + 76
		if end > len(encoded) {
			end = len(encoded)
		}
		lines += encoded[i:end] + "\n"
	}
	pemData := []byte("-----BEGIN LICENSE FILE-----\n" + lines + "-----END LICENSE FILE-----\n")

	env, err := ParseEnvelope(pemData)
	if err != nil {
		t.Fatalf("ParseEnvelope: %v", err)
	}
	if env.Enc != "dGVzdA==" {
		t.Errorf("Enc = %q, want %q", env.Enc, "dGVzdA==")
	}
}
