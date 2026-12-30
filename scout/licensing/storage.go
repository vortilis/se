// storage.go writes and removes the license file. LicenseManager reads it; the encryption of
// both is in crypto_aes.go.
//
// The anchor of the offline-grace window is the certificate's own signed issue time: the
// platform re-signs it on every successful validation. Delete() also removes the
// `.polar.meta` file an earlier version kept beside it.
package licensing

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// FileStorage handles encrypted .polar file persistence.
type FileStorage struct {
	filePath   string
	encryption EncryptionConfig
	logger     *logpkg.Logger
}

// NewFileStorage creates a storage handler for license files.
func NewFileStorage(filePath string, enc EncryptionConfig, log *logpkg.Logger) *FileStorage {
	return &FileStorage{
		filePath:   filePath,
		encryption: enc,
		logger:     log,
	}
}

// EncryptionConfig returns the encryption configuration for this storage.
func (s *FileStorage) EncryptionConfig() EncryptionConfig {
	return s.encryption
}

// FilePath returns the file this storage actually reads and writes.
//
// Exists so a caller that has just Save()d can point something at the SAME file
// rather than re-deriving one. Re-deriving means asking DefaultLicenseFilePath() —
// which answers with the platform default, not with wherever this storage was
// configured to live. Those two agreed for as long as nothing overrode the path, and
// the day an embedder did, a post-save reload silently addressed a file that had just
// been written somewhere else entirely.
func (s *FileStorage) FilePath() string {
	return s.filePath
}

// Save writes the license file, encrypted unless encryption is off.
func (s *FileStorage) Save(pemData []byte) error {
	return saveLicenseFile(s.filePath, s.encryption, ".polar-*", pemData)
}

func saveLicenseFile(filePath string, encryption EncryptionConfig, tempPattern string, pemData []byte) error {
	dir := filepath.Dir(filePath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create directory: %w", err)
	}
	dataToWrite := pemData
	if encryption.Enabled {
		encrypted, err := runEncryptPipeline(pemData, encryption, filePath)
		if err != nil {
			return fmt.Errorf("encrypt: %w", err)
		}
		dataToWrite = encrypted
	}

	tmp, err := os.CreateTemp(dir, tempPattern)
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()

	if _, err := tmp.Write(dataToWrite); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("write data: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close temp: %w", err)
	}

	if err := os.Rename(tmpName, filePath); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("rename: %w", err)
	}

	return nil
}

// Delete removes the .polar license file and its .polar.meta companion.
// Ignores os.ErrNotExist for either file (idempotent).
func (s *FileStorage) Delete() error {
	var errs []error

	if err := os.Remove(s.filePath); err != nil && !os.IsNotExist(err) {
		errs = append(errs, fmt.Errorf("remove license file: %w", err))
	}

	metaPath := s.filePath + ".meta"
	if err := os.Remove(metaPath); err != nil && !os.IsNotExist(err) {
		errs = append(errs, fmt.Errorf("remove meta file: %w", err))
	}

	if len(errs) > 0 {
		return fmt.Errorf("delete license storage: %w", errors.Join(errs...))
	}
	return nil
}
