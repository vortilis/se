// storage_iface_test.go covers the LicenseSecretStorage read seam:
//   - GetSecretData returns the Secret's Data map on the concrete K8s stores and
//     propagates errors (incl. NotFound) verbatim.
//   - the validators' ctor typed-nil guard keeps a process outside a cluster (nil concrete
//     k8sStorage) on the disk path — a true nil interface field, NOT a non-nil
//     interface wrapping a nil pointer (which would flip v.k8sStorage != nil to
//     true and wrongly take the K8s path / nil-deref).
package licensing

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
)

func TestGetSecretData(t *testing.T) {
	newStore := func(cs kubernetes.Interface) LicenseSecretStorage {
		return NewK8sSecretStorage(cs, "test-ns", nil)
	}

	t.Run("present", func(t *testing.T) {
		cs := fake.NewSimpleClientset(&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: "test-ns"},
			Data:       map[string][]byte{"meta": []byte("m"), "salt": []byte("s")},
		})
		data, err := newStore(cs).GetSecretData(context.Background())
		if err != nil {
			t.Fatalf("GetSecretData (present): %v", err)
		}
		if string(data["meta"]) != "m" || string(data["salt"]) != "s" {
			t.Errorf("data = %v, want meta=m salt=s", data)
		}
	})

	t.Run("notfound", func(t *testing.T) {
		// No Secret in the fake clientset → Get returns NotFound, which
		// GetSecretData must propagate as (nil, err) so callers keep their
		// existing best-effort handling (log + empty meta / nil salt).
		data, err := newStore(fake.NewSimpleClientset()).GetSecretData(context.Background())
		if err == nil {
			t.Error("GetSecretData (missing Secret): want error, got nil")
		}
		if data != nil {
			t.Errorf("GetSecretData (error): want nil map, got %v", data)
		}
	})
}

func TestValidatorCtor_TypedNilGuard(t *testing.T) {
	cfg := ValidatorConfig{}

	// NewLicenseValidator's k8sStorage param is the LicenseSecretStorage interface,
	// so callers MUST normalize a typed-nil concrete via
	// AsLicenseSecretStorage — that returns a true nil and the ctor guard then leaves
	// the field nil (the disk path). Passing the raw typed-nil would be a non-nil
	// interface wrapping nil → wrong K8s path; AsLicenseSecretStorage prevents it.
	t.Run("polar/typed-nil via AsLicenseSecretStorage", func(t *testing.T) {
		v := NewLicenseValidator(newManagerWithFP("/nonexistent", ModeStandalone), nil, nil,
			AsLicenseSecretStorage((*K8sSecretStorage)(nil)), cfg, nil)
		if v.k8sStorage != nil {
			t.Error("k8sStorage: want nil interface for normalized typed-nil, got non-nil")
		}
	})

	// Positive case: a non-nil concrete store must be assigned to the interface
	// field (standalone/K8s path), proving the guard does not drop real storage.
	t.Run("polar/non-nil-assigned", func(t *testing.T) {
		k8s := NewK8sSecretStorage(fake.NewSimpleClientset(), "test-ns", nil)
		v := NewLicenseValidator(newManagerWithFP("/nonexistent", ModeStandalone), nil, nil, AsLicenseSecretStorage(k8s), cfg, nil)
		if v.k8sStorage == nil {
			t.Error("k8sStorage: want non-nil interface for a real store, got nil")
		}
	})
}

// Exercises the read-swap's nil-map safety at the validator level: the Secret EXISTS (Get
// succeeds — not the NotFound path other tests cover) but its Data is empty, so
// GetSecretData returns a present-but-empty map. Indexing an absent key must be safe
// (nil, len 0) rather than a panic.
//
// What reads the Secret on this path is saveToSecret, fetching the encryption salt.
func TestSaveToSecret_K8s_EmptyData_NoPanic(t *testing.T) {
	cs := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: "test-ns"},
		// Data intentionally omitted → Get succeeds, GetSecretData returns empty map.
	})
	data := &LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw"}
	v := newTestValidatorWithK8s(t, data, &mockOnlineProvider{}, 7, cs)

	pem := []byte("-----BEGIN LICENSE FILE-----\nfresh\n-----END LICENSE FILE-----\n")
	v.saveToSecret(context.Background(), pem)

	secret, err := cs.CoreV1().Secrets("test-ns").Get(context.Background(), secretName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get secret: %v", err)
	}
	if len(secret.Data[secretKeyLicense]) == 0 {
		t.Error("certificate not written to a Secret whose Data was empty")
	}
}
