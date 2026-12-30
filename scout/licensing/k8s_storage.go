// k8s_storage.go provides K8sSecretStorage -- stateless license storage via Kubernetes Secret.
// Supports Create-or-Update (with resourceVersion optimistic locking) and Delete.
// No caching, no goroutines. Each operation is a direct API call.
// Secret name: scout-license, label: app.kubernetes.io/managed-by=vorpilot.
package licensing

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

const (
	// secretName is the K8s Secret name for license storage (matches Helm chart).
	secretName = "scout-license"

	// secretKeyLicense is the data key for the signed license PEM inside the Secret.
	secretKeyLicense = "license"

	// secretKeySalt is the data key for the salt file (storage.key) inside the Secret.
	// Only present when encryption is enabled.
	secretKeySalt = "storage.key"
)

// K8sSecretStorage manages license files in a Kubernetes Secret.
// Stateless: no caching, no goroutines. Each operation is a direct API call.
// Uses resourceVersion for optimistic locking on updates.
type K8sSecretStorage struct {
	clientset kubernetes.Interface
	namespace string // pod namespace (from downward API or InClusterConfig)
	logger    *logpkg.Logger
}

// NewK8sSecretStorage creates a new Secret-based license storage.
func NewK8sSecretStorage(clientset kubernetes.Interface, namespace string, logger *logpkg.Logger) *K8sSecretStorage {
	return &K8sSecretStorage{
		clientset: clientset,
		namespace: namespace,
		logger:    logger,
	}
}

// Save creates or updates the scout-license Secret with license data and optional salt.
// Uses optimistic locking (resourceVersion from Get) to prevent concurrent update conflicts.
// When saltData is nil (encryption disabled), only the "license" data key is stored.
func (s *K8sSecretStorage) Save(ctx context.Context, licenseData, saltData []byte) error {
	return saveK8sSecret(ctx, s.clientset, s.namespace, secretName, licenseData, saltData, s.logInfo)
}

func saveK8sSecret(
	ctx context.Context,
	clientset kubernetes.Interface,
	namespace string,
	name string,
	licenseData, saltData []byte,
	logInfo func(string, ...any),
) error {
	data := map[string][]byte{
		secretKeyLicense: licenseData,
	}
	if saltData != nil {
		data[secretKeySalt] = saltData
	}

	newSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels: map[string]string{
				ManagedByLabelKey: ManagedByValue,
			},
		},
		Data: data,
	}

	secrets := clientset.CoreV1().Secrets(namespace)
	existing, err := secrets.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			_, createErr := secrets.Create(ctx, newSecret, metav1.CreateOptions{})
			if createErr != nil {
				return fmt.Errorf("create secret %s: %w", name, createErr)
			}
			logInfo("created K8s Secret %s/%s", namespace, name)
			return nil
		}
		return fmt.Errorf("get secret %s: %w", name, err)
	}

	existing.Data = newSecret.Data
	existing.Labels = newSecret.Labels
	_, updateErr := secrets.Update(ctx, existing, metav1.UpdateOptions{})
	if updateErr != nil {
		return fmt.Errorf("update secret %s: %w", name, updateErr)
	}
	logInfo("updated K8s Secret %s/%s", namespace, name)
	return nil
}

// The `license.meta` data key is no longer written or read: the grace anchor lives inside
// the signed certificate now (see storage.go). A key left behind in an existing Secret is
// inert — UpdateKeys preserves keys it does not name, so it simply stops being consulted.

// UpdateKeys merges the provided key-value pairs into the existing Secret data.
// Preserves keys not present in the update map. Uses optimistic locking.
// If Secret does not exist, creates it with only the provided keys.
func (s *K8sSecretStorage) UpdateKeys(ctx context.Context, updates map[string][]byte) error {
	return updateK8sSecretKeys(ctx, s.clientset, s.namespace, secretName, updates, s.logInfo)
}

func updateK8sSecretKeys(
	ctx context.Context,
	clientset kubernetes.Interface,
	namespace string,
	name string,
	updates map[string][]byte,
	logInfo func(string, ...any),
) error {
	secrets := clientset.CoreV1().Secrets(namespace)
	existing, err := secrets.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			secret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      name,
					Namespace: namespace,
					Labels: map[string]string{
						ManagedByLabelKey: ManagedByValue,
					},
				},
				Data: updates,
			}
			_, createErr := secrets.Create(ctx, secret, metav1.CreateOptions{})
			if createErr != nil {
				return fmt.Errorf("create secret %s: %w", name, createErr)
			}
			logInfo("created K8s Secret %s/%s (keys: %d)", namespace, name, len(updates))
			return nil
		}
		return fmt.Errorf("get secret %s: %w", name, err)
	}

	if existing.Data == nil {
		existing.Data = make(map[string][]byte)
	}
	for k, v := range updates {
		existing.Data[k] = v
	}

	_, updateErr := secrets.Update(ctx, existing, metav1.UpdateOptions{})
	if updateErr != nil {
		return fmt.Errorf("update secret %s: %w", name, updateErr)
	}
	logInfo("updated K8s Secret %s/%s (merged keys: %d)", namespace, name, len(updates))
	return nil
}

// Delete removes the scout-license Secret. Idempotent: NotFound is not an error.
func (s *K8sSecretStorage) Delete(ctx context.Context) error {
	err := s.clientset.CoreV1().Secrets(s.namespace).Delete(ctx, secretName, metav1.DeleteOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil // already gone, idempotent
		}
		return fmt.Errorf("delete secret %s: %w", secretName, err)
	}
	s.logInfo("deleted K8s Secret %s/%s", s.namespace, secretName)
	return nil
}

// GetSecretData returns the license Secret's Data map. The error is propagated
// verbatim (including NotFound) so callers keep their existing best-effort
// handling; consumers only read individual keys, never mutate the map.
func (s *K8sSecretStorage) GetSecretData(ctx context.Context) (map[string][]byte, error) {
	existing, err := s.clientset.CoreV1().Secrets(s.namespace).Get(ctx, secretName, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	return existing.Data, nil
}

func (s *K8sSecretStorage) logInfo(format string, args ...any) {
	if s.logger != nil {
		s.logger.TypedInfof(logpkg.LogTypeLicensing, format, args...)
	}
}
