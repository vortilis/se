// keys.go provides embedded cryptographic keys for licensing.
// Platform key: Ed25519 public key for envelope verification (PEM PKIX), one per build
// tier: platformPublicPEM is in platform_env_{production,staging}.go, beside the address of
// the platform that signs with its pair.
// AES key: 32-byte key for license file encryption (combined with salt via HKDF). It is
// in every binary and in this source: it hides the file from a casual look and protects
// nothing. What makes a license valid is the platform's signature.
package licensing

import (
	"crypto/ed25519"
	"crypto/x509"
	_ "embed"
	"encoding/pem"
	"fmt"
)

//go:embed keys/embedded.key
var embeddedAESKeyRaw []byte

// PlatformPublicKey returns the Ed25519 public key every license certificate is verified
// with (PEM-encoded PKIX).
func PlatformPublicKey() (ed25519.PublicKey, error) {
	block, _ := pem.Decode(platformPublicPEM)
	if block == nil {
		return nil, fmt.Errorf("failed to decode the platform's public key PEM")
	}

	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse the platform's PKIX public key: %w", err)
	}

	edKey, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("the platform's key is %T, not Ed25519", key)
	}

	return edKey, nil
}

// EmbeddedAESKey returns a copy of the 32-byte AES key for license file encryption/decryption.
// This key is combined with a per-installation salt via HKDF-SHA256 to derive
// the actual AES-256-GCM encryption key.
//
// Returns a defensive copy to prevent callers from mutating the shared embedded key.
func EmbeddedAESKey() ([]byte, error) {
	if len(embeddedAESKeyRaw) != 32 {
		return nil, fmt.Errorf("embedded AES key: expected 32 bytes, got %d", len(embeddedAESKeyRaw))
	}
	keyCopy := make([]byte, 32)
	copy(keyCopy, embeddedAESKeyRaw)
	return keyCopy, nil
}
