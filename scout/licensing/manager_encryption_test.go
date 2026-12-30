// manager_encryption_test.go tests LicenseManager loading AES-256-GCM encrypted license
// files: encrypted round trip, a plaintext file, encryption off and bad ciphertext.
package licensing

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

// --- AES-256-GCM encryption tests ---

// TestLoadEncryptedLicense verifies the full pipeline: encrypted .lic -> decrypt -> parse -> state.
func TestLoadEncryptedLicense(t *testing.T) {
	dir := t.TempDir()

	// Read valid plaintext license
	plaintext, err := os.ReadFile(filepath.Join("testdata", "valid.lic"))
	if err != nil {
		t.Fatalf("read valid.lic: %v", err)
	}

	// Create salt file
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		t.Fatalf("generate salt: %v", err)
	}
	saltPath := filepath.Join(dir, "storage.key")
	if err := os.WriteFile(saltPath, salt, 0600); err != nil {
		t.Fatalf("write salt: %v", err)
	}

	// Derive key and encrypt
	embKey, _ := EmbeddedAESKey()
	aesKey, _ := deriveKey(embKey, salt)
	encrypted := encryptForTest(t, plaintext, aesKey)

	// Write encrypted license
	licPath := filepath.Join(dir, "license.lic")
	if err := os.WriteFile(licPath, encrypted, 0600); err != nil {
		t.Fatalf("write encrypted license: %v", err)
	}

	mgr := NewLicenseManager(licPath, ModeStandalone, EncryptionConfig{
		Enabled:      true,
		SaltFilePath: saltPath,
	}, nil)
	mgr.SetProvider(&mockProvider{result: activeLicense()})

	if err := mgr.Load(); err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if mgr.State() == StateNoLicense || mgr.State() == StateInvalid {
		t.Errorf("unexpected state %q after loading encrypted license", mgr.State())
	}
}

// A plaintext file under encryption: taken without a salt beside it — an administrator put it
// there by hand, perhaps into a Secret mounted read-only — and refused with one.
func TestLoadPlaintextUnderEncryption(t *testing.T) {
	license, err := os.ReadFile(filepath.Join("testdata", "valid.lic"))
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		salt []byte
		want LicenseState
	}{
		"no salt": {nil, StateActive},
		"a salt":  {make([]byte, saltSize), StateInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "license")
			if err := os.WriteFile(path, license, 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.salt != nil {
				if err := os.WriteFile(filepath.Join(dir, saltFileExt), tc.salt, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(dir, 0o500); err != nil { // as the volume of a Secret
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
			mgr := NewLicenseManager(path, ModeStandalone, EncryptionConfig{Enabled: true}, nil)
			mgr.SetProvider(&mockProvider{result: activeLicense()})
			_ = mgr.Load()
			if got := mgr.State(); got != tc.want {
				t.Errorf("state = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestLoadEncryptionDisabledIgnoresEncryption confirms that EncryptionEnabled=false
// reads .lic as plaintext PEM (default standalone behavior unchanged).
func TestLoadEncryptionDisabledIgnoresEncryption(t *testing.T) {
	licPath := filepath.Join("testdata", "valid.lic")

	mgr := NewLicenseManager(licPath, ModeStandalone, EncryptionConfig{Enabled: false}, nil)
	mgr.SetProvider(&mockProvider{result: activeLicense()})
	if err := mgr.Load(); err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if mgr.State() == StateNoLicense || mgr.State() == StateInvalid {
		t.Errorf("state = %q, want active state with plaintext PEM", mgr.State())
	}
}

// TestLoadEncryptedInvalidCiphertextNotPEM verifies that when EncryptionEnabled=true
// and data is neither valid ciphertext nor PEM, an error is returned.
func TestLoadEncryptedInvalidCiphertextNotPEM(t *testing.T) {
	dir := t.TempDir()

	// Write random binary (not PEM, not valid ciphertext)
	licPath := filepath.Join(dir, "license.lic")
	if err := os.WriteFile(licPath, []byte("not-pem-not-encrypted-garbage"), 0600); err != nil {
		t.Fatalf("write garbage: %v", err)
	}

	mgr := NewLicenseManager(licPath, ModeStandalone, EncryptionConfig{
		Enabled:      true,
		SaltFilePath: filepath.Join(dir, "storage.key"),
	}, nil)

	err := mgr.Load()
	if err == nil {
		t.Fatal("Load() should fail for invalid ciphertext that is not PEM")
	}
}
