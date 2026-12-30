// storage_iface.go defines the consumer-side storage interface the license
// validators depend on.
//
// Scope: EXACTLY the validators' call sites (Save / EncryptionConfig). Nothing is
// persisted beside the certificate: the grace anchor travels inside it, signed.
//
// The K8s Secret store has its own consumer interface below (LicenseSecretStorage).
// Raw Secret reads go through its GetSecretData, never through the concrete
// storage's clientset and namespace, so the seam is a clean method set.
package licensing

import (
	"context"
	"reflect"
)

// LicenseStorage is the on-disk license file store as used by the validators.
type LicenseStorage interface {
	Save(pemData []byte) error
	EncryptionConfig() EncryptionConfig
}

// Compile-time guard: a method-set drift on the concrete store becomes a build
// failure here rather than a call-site mismatch later.
var _ LicenseStorage = (*FileStorage)(nil)

// LicenseSecretStorage is the K8s Secret license store as used by the validators
// in standalone mode. GetSecretData is a raw read (the license and the salt live under
// individual keys); UpdateKeys is a partial merge-write. This is EXACTLY the
// validators' call set — no Save/Delete/Exists (validators never call those).
type LicenseSecretStorage interface {
	GetSecretData(ctx context.Context) (map[string][]byte, error)
	UpdateKeys(ctx context.Context, updates map[string][]byte) error
}

// Compile-time guard for the concrete K8s Secret store.
var _ LicenseSecretStorage = (*K8sSecretStorage)(nil)

// AsLicenseSecretStorage normalizes a concrete K8s Secret store into the
// LicenseSecretStorage interface, returning a TRUE nil interface when the concrete
// pointer is nil. Call sites must use this when passing deps.*SecretStorage (typed
// *K8s*SecretStorage, nil outside a cluster) into NewLicenseValidator's interface
// param: a raw nil concrete pointer assigned to the interface would be a non-nil
// interface wrapping a nil pointer, flipping the validator's k8sStorage != nil guard
// to true and wrongly taking the K8s path.
func AsLicenseSecretStorage[T LicenseSecretStorage](concrete T) LicenseSecretStorage {
	if isNilLicenseStorage(concrete) {
		return nil
	}
	return concrete
}

// isNilLicenseStorage reports whether v is a nil pointer (typed-nil). Named
// distinctly from the service package's isNilStorage (different package).
func isNilLicenseStorage(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	return rv.Kind() == reflect.Ptr && rv.IsNil()
}
