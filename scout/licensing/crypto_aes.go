// crypto_aes.go provides AES-256-GCM encryption/decryption for encrypted license files.
// Covers the license files a standalone Scout keeps on disk (SCOUT_LICENSE_ENCRYPTION_ENABLED,
// on by default).
// Key derivation: embedded key + per-installation salt -> HKDF-SHA256 -> AES-256-GCM key.
// Shared pipeline: runEncryptPipeline / runDecryptPipeline used by both LicenseManager and FileStorage.
package licensing

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/crypto/hkdf"
)

const (
	saltSize    = 32
	aesKeySize  = 32
	hkdfInfo    = "vorp-license-encryption"
	saltFileExt = "storage.key"
)

// EncryptionConfig holds AES-256-GCM encryption settings for license files.
type EncryptionConfig struct {
	// Enabled controls whether the manager attempts AES decryption before PEM parsing.
	Enabled bool

	// SaltFilePath overrides the default salt file location.
	// Default: "" (auto = same directory as the .lic file, named "storage.key").
	SaltFilePath string
}

// runEncryptPipeline encrypts a license file, with a new salt if there is none yet.
// Shared by LicenseManager and FileStorage to avoid code duplication.
func runEncryptPipeline(plaintext []byte, enc EncryptionConfig, licenseFilePath string) ([]byte, error) {
	salt, err := ensureSalt(enc.saltPath(licenseFilePath))
	if err != nil {
		return nil, fmt.Errorf("ensure salt: %w", err)
	}
	return encryptWithSalt(plaintext, salt)
}

// runDecryptPipeline decrypts a license file. One without a salt beside it was
// never encrypted and is returned as it is, as ReloadFromBytes takes a Secret
// without one: an administrator may put the file of an air-gapped license there
// by hand. What protects a license is its signature, checked after this.
// Reading creates nothing: the file may lie in a read-only volume.
func runDecryptPipeline(data []byte, enc EncryptionConfig, licenseFilePath string) ([]byte, error) {
	salt, err := readSalt(enc.saltPath(licenseFilePath))
	if errors.Is(err, os.ErrNotExist) {
		return data, nil
	}
	if err != nil {
		return nil, err
	}
	return decryptWithSalt(data, salt)
}

func (enc EncryptionConfig) saltPath(licenseFilePath string) string {
	if enc.SaltFilePath != "" {
		return enc.SaltFilePath
	}
	return saltPathForLicense(licenseFilePath)
}

// encryptWithSalt encrypts plaintext using embedded AES key + provided salt (no file I/O).
// Used by LicenseValidator when saving updated license to K8s Secret.
func encryptWithSalt(plaintext, salt []byte) ([]byte, error) {
	embeddedKey, err := EmbeddedAESKey()
	if err != nil {
		return nil, fmt.Errorf("load embedded AES key: %w", err)
	}
	key, err := deriveKey(embeddedKey, salt)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	return encrypt(plaintext, key)
}

// decryptWithSalt decrypts ciphertext using embedded AES key + provided salt (no file I/O).
// Used by ReloadFromBytes when processing encrypted license data from K8s Secret Watch events.
func decryptWithSalt(ciphertext, salt []byte) ([]byte, error) {
	embeddedKey, err := EmbeddedAESKey()
	if err != nil {
		return nil, fmt.Errorf("load embedded AES key: %w", err)
	}
	key, err := deriveKey(embeddedKey, salt)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	return decrypt(ciphertext, key)
}

// deriveKey derives a 32-byte AES-256-GCM key from embedded key + salt using HKDF-SHA256.
func deriveKey(embeddedKey, salt []byte) ([]byte, error) {
	if len(embeddedKey) != aesKeySize {
		return nil, fmt.Errorf("embedded key: expected %d bytes, got %d", aesKeySize, len(embeddedKey))
	}
	if len(salt) != saltSize {
		return nil, fmt.Errorf("salt: expected %d bytes, got %d", saltSize, len(salt))
	}

	hkdfReader := hkdf.New(sha256.New, embeddedKey, salt, []byte(hkdfInfo))
	key := make([]byte, aesKeySize)
	if _, err := io.ReadFull(hkdfReader, key); err != nil {
		return nil, fmt.Errorf("HKDF key derivation: %w", err)
	}
	return key, nil
}

// encrypt encrypts plaintext with AES-256-GCM, prepending the nonce.
// Output format: [12-byte nonce][ciphertext+tag] (same as decrypt expects).
func encrypt(plaintext, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

// decrypt decrypts AES-256-GCM ciphertext. Expects nonce prepended to ciphertext.
// Format: [12-byte nonce][ciphertext+tag]
func decrypt(ciphertext, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, errors.New("ciphertext too short: smaller than nonce")
	}

	nonce, encrypted := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, encrypted, nil)
	if err != nil {
		return nil, fmt.Errorf("GCM decrypt: %w", err)
	}

	return plaintext, nil
}

// readSalt reads the salt file; a missing one is os.ErrNotExist.
func readSalt(saltPath string) ([]byte, error) {
	data, err := os.ReadFile(saltPath)
	if err != nil {
		return nil, fmt.Errorf("read salt file: %w", err)
	}
	if len(data) != saltSize {
		return nil, fmt.Errorf("salt file %s: expected %d bytes, got %d", saltPath, saltSize, len(data))
	}
	return data, nil
}

// ensureSalt reads an existing salt file or creates a new one with random bytes.
// Creation is atomic (temp file + rename) to prevent partial writes.
func ensureSalt(saltPath string) ([]byte, error) {
	existing, err := readSalt(saltPath)
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		return existing, err
	}

	// Create new salt atomically
	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("generate random salt: %w", err)
	}

	dir := filepath.Dir(saltPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create salt directory: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".salt-*")
	if err != nil {
		return nil, fmt.Errorf("create temp salt file: %w", err)
	}
	tmpName := tmp.Name()

	if _, err := tmp.Write(salt); err != nil {
		_ = tmp.Close()        // Preserve the primary write error.
		_ = os.Remove(tmpName) // Best-effort cleanup of the incomplete file.
		return nil, fmt.Errorf("write salt: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName) // Preserve the primary close error.
		return nil, fmt.Errorf("close temp salt file: %w", err)
	}

	if err := os.Rename(tmpName, saltPath); err != nil {
		_ = os.Remove(tmpName) // Preserve the primary rename error.
		return nil, fmt.Errorf("rename salt file: %w", err)
	}

	return salt, nil
}

// saltPathForLicense returns the default salt file path for a given license file.
// Places storage.key in the same directory as the .lic file.
func saltPathForLicense(licFilePath string) string {
	return filepath.Join(filepath.Dir(licFilePath), saltFileExt)
}
