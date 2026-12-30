// token_test.go verifies the token format: shape checks before any lookup,
// hash-only storage with constant-time comparison, and the user key used for
// object names and labels.
package kubeaccess

import (
	"strings"
	"testing"
)

func TestNewToken_ParsesBackAndMatchesItsHash(t *testing.T) {
	token, id, hash, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(token, TokenPrefix) || !ValidID(id) || len(hash) != 64 {
		t.Fatalf("token=%q id=%q hash=%q", token, id, hash)
	}
	gotID, secret, ok := ParseToken(token)
	if !ok || gotID != id {
		t.Fatalf("ParseToken = %q, %v", gotID, ok)
	}
	if !SecretMatches(secret, hash) {
		t.Fatal("secret does not match its own hash")
	}
	if SecretMatches(secret+"x", hash) || SecretMatches(secret, strings.Repeat("0", 64)) {
		t.Fatal("a wrong secret matched")
	}
	if strings.Contains(hash, secret) {
		t.Fatal("hash contains the secret")
	}
	other, otherID, _, _ := NewToken()
	if other == token || otherID == id {
		t.Fatal("two tokens are equal")
	}
}

func TestParseToken_RejectsMalformedTokens(t *testing.T) {
	token, _, _, _ := NewToken()
	id, secret, _ := ParseToken(token)
	for name, raw := range map[string]string{
		"no prefix":    strings.TrimPrefix(token, TokenPrefix),
		"other prefix": "vpx_" + strings.TrimPrefix(token, TokenPrefix),
		"short id":     TokenPrefix + id[:10] + "_" + secret,
		"uppercase id": TokenPrefix + strings.ToUpper(id) + "_" + secret,
		"no secret":    TokenPrefix + id + "_",
		"short secret": TokenPrefix + id + "_" + secret[:20],
		"not base64":   TokenPrefix + id + "_" + strings.Repeat("!", len(secret)),
		"no separator": TokenPrefix + id + secret,
		"empty":        "",
	} {
		if _, _, ok := ParseToken(raw); ok {
			t.Errorf("%s: accepted %q", name, raw)
		}
	}
}

func TestUserKeyAndNames(t *testing.T) {
	key := UserKey("alice@example.com")
	if len(key) != 40 || key == UserKey("bob@example.com") || key != UserKey("alice@example.com") {
		t.Fatalf("user key = %q", key)
	}
	if GrantName("alice@example.com") != "kag-"+key {
		t.Fatalf("grant name = %q", GrantName("alice@example.com"))
	}
	if TokenName("0123456789abcdef0123") != "kat-0123456789abcdef0123" {
		t.Fatalf("token name = %q", TokenName("0123456789abcdef0123"))
	}
}
