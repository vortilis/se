// storage_test.go tests FileStorage: what Save writes, encrypted or not, over an earlier file
// and into a new directory, and an idempotent Delete.
package licensing

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

var testCertificate = []byte("-----BEGIN LICENSE FILE-----\ntest-data\n-----END LICENSE FILE-----\n")

func newTestStorage(t *testing.T, encrypted bool) *FileStorage {
	t.Helper()
	return NewFileStorage(filepath.Join(t.TempDir(), "license.polar"), EncryptionConfig{Enabled: encrypted}, nil)
}

func save(t *testing.T, storage *FileStorage, data []byte) (written []byte) {
	t.Helper()
	if err := storage.Save(data); err != nil {
		t.Fatalf("Save: %v", err)
	}
	written, err := os.ReadFile(storage.FilePath())
	if err != nil {
		t.Fatal(err)
	}
	return written
}

func TestFileStorage_SaveEncrypts(t *testing.T) {
	storage := newTestStorage(t, true)
	written := save(t, storage, testCertificate)
	if bytes.Contains(written, []byte("LICENSE")) {
		t.Fatal("the file on disk is plaintext")
	}
	read, err := runDecryptPipeline(written, storage.EncryptionConfig(), storage.FilePath())
	if err != nil || !bytes.Equal(read, testCertificate) {
		t.Fatalf("read back %q, %v", read, err)
	}
	// Without a path of its own the salt lies beside the license.
	if _, err := os.Stat(filepath.Join(filepath.Dir(storage.FilePath()), saltFileExt)); err != nil {
		t.Fatalf("the salt: %v", err)
	}
}

func TestFileStorage_SaveWithoutEncryption(t *testing.T) {
	storage := newTestStorage(t, false)
	if written := save(t, storage, testCertificate); !bytes.Equal(written, testCertificate) {
		t.Fatalf("written = %q", written)
	}
	second := []byte("another license")
	if written := save(t, storage, second); !bytes.Equal(written, second) {
		t.Fatalf("written over the first = %q", written)
	}
}

func TestFileStorage_SaveCreatesTheDirectory(t *testing.T) {
	storage := NewFileStorage(filepath.Join(t.TempDir(), "sub", "deep", "license.polar"), EncryptionConfig{}, nil)
	save(t, storage, testCertificate)
}

func TestFileStorage_Delete(t *testing.T) {
	storage := newTestStorage(t, false)
	if err := storage.Delete(); err != nil {
		t.Fatalf("nothing to delete: %v", err)
	}
	save(t, storage, testCertificate)
	// Nothing writes the .meta file any more, but an earlier version did.
	meta := storage.FilePath() + ".meta"
	if err := os.WriteFile(meta, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := storage.Delete(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{storage.FilePath(), meta} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%s is still there (%v)", filepath.Base(path), err)
		}
	}
}
