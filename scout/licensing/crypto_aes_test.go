// crypto_aes_test.go tests the encryption of the stored license: AES-256-GCM, the HKDF key
// derivation and the salt file.
package licensing

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

// encryptForTest is a test helper that delegates to production encrypt().
func encryptForTest(t *testing.T, plaintext, key []byte) []byte {
	t.Helper()
	ciphertext, err := encrypt(plaintext, key)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	return ciphertext
}

func TestDeriveKey_Deterministic(t *testing.T) {
	embeddedKey := make([]byte, 32)
	salt := make([]byte, 32)
	for i := range embeddedKey {
		embeddedKey[i] = byte(i)
	}
	for i := range salt {
		salt[i] = byte(i + 100)
	}

	key1, err := deriveKey(embeddedKey, salt)
	if err != nil {
		t.Fatalf("deriveKey 1: %v", err)
	}
	key2, err := deriveKey(embeddedKey, salt)
	if err != nil {
		t.Fatalf("deriveKey 2: %v", err)
	}

	if len(key1) != aesKeySize {
		t.Errorf("key length = %d, want %d", len(key1), aesKeySize)
	}
	for i := range key1 {
		if key1[i] != key2[i] {
			t.Fatalf("keys differ at byte %d: %d != %d", i, key1[i], key2[i])
		}
	}
}

func TestDeriveKey_DifferentSalt(t *testing.T) {
	embeddedKey := make([]byte, 32)
	salt1 := make([]byte, 32)
	salt2 := make([]byte, 32)
	salt2[0] = 1 // different salt

	key1, err := deriveKey(embeddedKey, salt1)
	if err != nil {
		t.Fatalf("deriveKey 1: %v", err)
	}
	key2, err := deriveKey(embeddedKey, salt2)
	if err != nil {
		t.Fatalf("deriveKey 2: %v", err)
	}

	same := true
	for i := range key1 {
		if key1[i] != key2[i] {
			same = false
			break
		}
	}
	if same {
		t.Error("different salts produced identical keys")
	}
}

func TestDeriveKey_InvalidKeySize(t *testing.T) {
	_, err := deriveKey(make([]byte, 16), make([]byte, 32))
	if err == nil {
		t.Fatal("expected error for 16-byte key")
	}
}

func TestDeriveKey_InvalidSaltSize(t *testing.T) {
	_, err := deriveKey(make([]byte, 32), make([]byte, 16))
	if err == nil {
		t.Fatal("expected error for 16-byte salt")
	}
}

func TestDecrypt_RoundTrip(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	plaintext := []byte("Hello, AES-256-GCM license encryption!")
	ciphertext := encryptForTest(t, plaintext, key)

	decrypted, err := decrypt(ciphertext, key)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}

	if string(decrypted) != string(plaintext) {
		t.Errorf("decrypted = %q, want %q", decrypted, plaintext)
	}
}

func TestDecrypt_TooShort(t *testing.T) {
	key := make([]byte, 32)
	_, err := decrypt([]byte{1, 2, 3}, key)
	if err == nil {
		t.Fatal("expected error for short ciphertext")
	}
}

func TestDecrypt_InvalidKey(t *testing.T) {
	correctKey := make([]byte, 32)
	wrongKey := make([]byte, 32)
	wrongKey[0] = 1

	plaintext := []byte("test data")
	ciphertext := encryptForTest(t, plaintext, correctKey)

	_, err := decrypt(ciphertext, wrongKey)
	if err == nil {
		t.Fatal("expected error for wrong key")
	}
}

func TestDecrypt_TamperedCiphertext(t *testing.T) {
	key := make([]byte, 32)
	plaintext := []byte("test data")
	ciphertext := encryptForTest(t, plaintext, key)

	// Tamper with ciphertext (after nonce)
	if len(ciphertext) > 13 {
		ciphertext[13] ^= 0xff
	}

	_, err := decrypt(ciphertext, key)
	if err == nil {
		t.Fatal("expected error for tampered ciphertext")
	}
}

func TestEnsureSalt_CreateNew(t *testing.T) {
	dir := t.TempDir()
	saltPath := filepath.Join(dir, "storage.key")

	salt, err := ensureSalt(saltPath)
	if err != nil {
		t.Fatalf("ensureSalt: %v", err)
	}

	if len(salt) != saltSize {
		t.Errorf("salt length = %d, want %d", len(salt), saltSize)
	}

	// Verify file was created
	data, err := os.ReadFile(saltPath)
	if err != nil {
		t.Fatalf("read salt file: %v", err)
	}
	if len(data) != saltSize {
		t.Errorf("file size = %d, want %d", len(data), saltSize)
	}
}

func TestEnsureSalt_ReadExisting(t *testing.T) {
	dir := t.TempDir()
	saltPath := filepath.Join(dir, "storage.key")

	// Write known salt
	known := make([]byte, saltSize)
	for i := range known {
		known[i] = byte(i)
	}
	if err := os.WriteFile(saltPath, known, 0600); err != nil {
		t.Fatal(err)
	}

	salt, err := ensureSalt(saltPath)
	if err != nil {
		t.Fatalf("ensureSalt: %v", err)
	}

	for i := range salt {
		if salt[i] != known[i] {
			t.Fatalf("salt differs at byte %d", i)
		}
	}
}

func TestEnsureSalt_Idempotent(t *testing.T) {
	dir := t.TempDir()
	saltPath := filepath.Join(dir, "storage.key")

	salt1, err := ensureSalt(saltPath)
	if err != nil {
		t.Fatalf("ensureSalt 1: %v", err)
	}

	salt2, err := ensureSalt(saltPath)
	if err != nil {
		t.Fatalf("ensureSalt 2: %v", err)
	}

	for i := range salt1 {
		if salt1[i] != salt2[i] {
			t.Fatalf("salts differ at byte %d on second call", i)
		}
	}
}

func TestEnsureSalt_InvalidSize(t *testing.T) {
	dir := t.TempDir()
	saltPath := filepath.Join(dir, "storage.key")

	// Write wrong-size salt
	if err := os.WriteFile(saltPath, []byte("short"), 0600); err != nil {
		t.Fatal(err)
	}

	_, err := ensureSalt(saltPath)
	if err == nil {
		t.Fatal("expected error for wrong-size salt file")
	}
}

func TestEnsureSalt_CreatesDirIfNeeded(t *testing.T) {
	dir := t.TempDir()
	saltPath := filepath.Join(dir, "subdir", "deep", "storage.key")

	salt, err := ensureSalt(saltPath)
	if err != nil {
		t.Fatalf("ensureSalt: %v", err)
	}
	if len(salt) != saltSize {
		t.Errorf("salt length = %d, want %d", len(salt), saltSize)
	}
}

func TestSaltPathForLicense(t *testing.T) {
	got := saltPathForLicense("/opt/licenses/app.lic")
	want := "/opt/licenses/storage.key"
	if got != want {
		t.Errorf("saltPathForLicense = %q, want %q", got, want)
	}
}

func TestEncrypt_RoundTrip(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	plaintext := []byte("Hello, production encrypt!")
	ciphertext, err := encrypt(plaintext, key)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	decrypted, err := decrypt(ciphertext, key)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}

	if string(decrypted) != string(plaintext) {
		t.Errorf("decrypted = %q, want %q", decrypted, plaintext)
	}
}

func TestEncrypt_DifferentCiphertextEachCall(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	plaintext := []byte("same input")
	ct1, err := encrypt(plaintext, key)
	if err != nil {
		t.Fatalf("encrypt 1: %v", err)
	}
	ct2, err := encrypt(plaintext, key)
	if err != nil {
		t.Fatalf("encrypt 2: %v", err)
	}

	if string(ct1) == string(ct2) {
		t.Error("two encryptions produced identical ciphertext (nonce reuse?)")
	}
}
