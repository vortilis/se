package licensing

import (
	"crypto/ed25519"
	"testing"
)

func TestPlatformPublicKey(t *testing.T) {
	key, err := PlatformPublicKey()
	if err != nil {
		t.Fatalf("PlatformPublicKey: %v", err)
	}
	if len(key) != ed25519.PublicKeySize {
		t.Errorf("key size = %d, want %d", len(key), ed25519.PublicKeySize)
	}
}
