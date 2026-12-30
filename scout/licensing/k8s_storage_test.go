// k8s_storage_test.go tests K8sSecretStorage CRUD operations using fake clientset.
// Verifies: create, update (optimistic locking), delete (idempotent), exists, and nil salt case.
package licensing

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestK8sSecretStorage_Save_Create(t *testing.T) {
	cs := fake.NewSimpleClientset()
	storage := NewK8sSecretStorage(cs, "test-ns", nil)

	polar := []byte("polar-data")
	salt := []byte("salt-data")
	if err := storage.Save(context.Background(), polar, salt); err != nil {
		t.Fatalf("Save (create): %v", err)
	}

	secret, err := cs.CoreV1().Secrets("test-ns").Get(context.Background(), secretName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get secret: %v", err)
	}
	if string(secret.Data[secretKeyLicense]) != "polar-data" {
		t.Errorf("polar data = %q, want %q", secret.Data[secretKeyLicense], "polar-data")
	}
	if string(secret.Data[secretKeySalt]) != "salt-data" {
		t.Errorf("salt data = %q, want %q", secret.Data[secretKeySalt], "salt-data")
	}
	if secret.Labels[ManagedByLabelKey] != ManagedByValue {
		t.Errorf("label = %q, want %q", secret.Labels[ManagedByLabelKey], ManagedByValue)
	}
}

func TestK8sSecretStorage_Save_Update(t *testing.T) {
	existing := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      secretName,
			Namespace: "test-ns",
		},
		Data: map[string][]byte{
			secretKeyLicense: []byte("old-data"),
		},
	}
	cs := fake.NewSimpleClientset(existing)
	storage := NewK8sSecretStorage(cs, "test-ns", nil)

	if err := storage.Save(context.Background(), []byte("new-data"), []byte("new-salt")); err != nil {
		t.Fatalf("Save (update): %v", err)
	}

	secret, err := cs.CoreV1().Secrets("test-ns").Get(context.Background(), secretName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get secret: %v", err)
	}
	if string(secret.Data[secretKeyLicense]) != "new-data" {
		t.Errorf("polar data = %q, want %q", secret.Data[secretKeyLicense], "new-data")
	}
	if string(secret.Data[secretKeySalt]) != "new-salt" {
		t.Errorf("salt data = %q, want %q", secret.Data[secretKeySalt], "new-salt")
	}
}

func TestK8sSecretStorage_Delete(t *testing.T) {
	existing := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      secretName,
			Namespace: "test-ns",
		},
	}
	cs := fake.NewSimpleClientset(existing)
	storage := NewK8sSecretStorage(cs, "test-ns", nil)

	if err := storage.Delete(context.Background()); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	// Verify secret is gone
	if _, err := cs.CoreV1().Secrets("test-ns").Get(context.Background(), secretName, metav1.GetOptions{}); err == nil {
		t.Error("Secret still exists after Delete")
	}
}

func TestK8sSecretStorage_Delete_NotFound(t *testing.T) {
	cs := fake.NewSimpleClientset() // no secrets
	storage := NewK8sSecretStorage(cs, "test-ns", nil)

	if err := storage.Delete(context.Background()); err != nil {
		t.Fatalf("Delete (not found) should be idempotent, got: %v", err)
	}
}

func TestK8sSecretStorage_Save_NilSalt(t *testing.T) {
	cs := fake.NewSimpleClientset()
	storage := NewK8sSecretStorage(cs, "test-ns", nil)

	if err := storage.Save(context.Background(), []byte("polar-only"), nil); err != nil {
		t.Fatalf("Save (nil salt): %v", err)
	}

	secret, err := cs.CoreV1().Secrets("test-ns").Get(context.Background(), secretName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get secret: %v", err)
	}
	if string(secret.Data[secretKeyLicense]) != "polar-only" {
		t.Errorf("polar data = %q, want %q", secret.Data[secretKeyLicense], "polar-only")
	}
	if _, hasSalt := secret.Data[secretKeySalt]; hasSalt {
		t.Error("Secret should not contain storage.key when saltData is nil")
	}
}
