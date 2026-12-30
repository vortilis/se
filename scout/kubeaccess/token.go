// Package kubeaccess is kubectl access through the hub: personal
// opaque tokens and per-user grants stored as custom resources, the lease and
// expiry rules, the hub-side writer and the kube-proxy's read side.
//
// token.go is the token format. A token is
//
//	vpt_<id>_<secret>
//
// with a 20-hex-digit id (the object name suffix, so a lookup is one key) and a
// 256-bit base64url secret. Only the SHA-256 of the secret is stored; it is
// compared in constant time. The fixed prefix lets secret scanners recognize a
// leaked token.
package kubeaccess

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	// TokenPrefix starts every token.
	TokenPrefix = "vpt_"
	idBytes     = 10
	secretBytes = 32
)

var secretEncoding = base64.RawURLEncoding

// NewToken returns a fresh token, its id and the hex SHA-256 of its secret.
func NewToken() (token, id, secretHash string, err error) {
	rawID := make([]byte, idBytes)
	if _, err := rand.Read(rawID); err != nil {
		return "", "", "", fmt.Errorf("generate token id: %w", err)
	}
	rawSecret := make([]byte, secretBytes)
	if _, err := rand.Read(rawSecret); err != nil {
		return "", "", "", fmt.Errorf("generate token secret: %w", err)
	}
	id = hex.EncodeToString(rawID)
	secret := secretEncoding.EncodeToString(rawSecret)
	return TokenPrefix + id + "_" + secret, id, HashSecret(secret), nil
}

// ParseToken splits a token into id and secret. It checks the shape only: a
// well-formed token may still be unknown or revoked.
func ParseToken(token string) (id, secret string, ok bool) {
	rest, found := strings.CutPrefix(token, TokenPrefix)
	if !found {
		return "", "", false
	}
	id, secret, found = strings.Cut(rest, "_")
	if !found || !ValidID(id) {
		return "", "", false
	}
	decoded, err := secretEncoding.DecodeString(secret)
	if err != nil || len(decoded) != secretBytes {
		return "", "", false
	}
	return id, secret, true
}

// ValidID reports whether id has the shape of a token id: exactly 20 lowercase
// hex digits. It is checked before any cache-miss read, so a random string
// never costs an API call.
func ValidID(id string) bool {
	if len(id) != 2*idBytes {
		return false
	}
	for _, c := range id {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// HashSecret is the stored form of a secret.
func HashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// SecretMatches compares a presented secret with a stored hash in constant
// time.
func SecretMatches(secret, storedHash string) bool {
	presented := HashSecret(secret)
	return len(storedHash) == len(presented) &&
		subtle.ConstantTimeCompare([]byte(presented), []byte(storedHash)) == 1
}

// UserKey is the 40-hex-digit SHA-256 prefix of a user name: the grant's
// object name and the token's user label. A user name (an e-mail address) is
// neither a valid object name nor a label value.
func UserKey(user string) string {
	sum := sha256.Sum256([]byte(user))
	return hex.EncodeToString(sum[:20])
}
