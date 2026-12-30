// store.go keeps when the hub asked last and what it was told, in the Secret
// scout-update-check of the hub's namespace. Only the leader reads and writes
// it. Scout creates it with the first check; Helm never renders it.
package updatecheck

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"

	"vortilis.com/vorpilot/internal/enterprise/labels"
)

const (
	// SecretName is the Secret; the chart's Role names it too.
	SecretName = "scout-update-check"
	dataKey    = "state"

	apiTimeout = 10 * time.Second
)

// state is the Secret's content.
type state struct {
	// AskedAt is written before the request goes out.
	AskedAt time.Time `json:"askedAt"`
	// Answered: the request made at AskedAt was answered. Without it Answer is
	// an earlier one.
	Answered bool            `json:"answered"`
	Answer   json.RawMessage `json:"answer,omitempty"`
}

type store struct {
	secrets   corev1client.SecretInterface
	namespace string
}

func newStore(clientset kubernetes.Interface, namespace string) *store {
	return &store{secrets: clientset.CoreV1().Secrets(namespace), namespace: namespace}
}

// load reads the Secret: nil without one. Content that cannot be read is no
// content, and the next check replaces it.
func (s *store) load(ctx context.Context) (*corev1.Secret, state, error) {
	ctx, cancel := context.WithTimeout(ctx, apiTimeout)
	defer cancel()
	secret, err := s.secrets.Get(ctx, SecretName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, state{}, nil
	}
	if err != nil {
		return nil, state{}, fmt.Errorf("read Secret %s/%s: %w", s.namespace, SecretName, err)
	}
	var st state
	if json.Unmarshal(secret.Data[dataKey], &st) != nil {
		st = state{}
	}
	return secret, st, nil
}

// save writes st over secret, the one load returned (nil: there is none), and
// returns the written one. A write that lost to another replica's is an error.
func (s *store) save(ctx context.Context, secret *corev1.Secret, st state) (*corev1.Secret, error) {
	data, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, apiTimeout)
	defer cancel()
	var written *corev1.Secret
	if secret == nil {
		written, err = s.secrets.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name: SecretName, Namespace: s.namespace,
				Labels: map[string]string{labels.ManagedByKey: labels.ManagedByValue},
			},
			Data: map[string][]byte{dataKey: data},
		}, metav1.CreateOptions{})
	} else {
		next := secret.DeepCopy()
		next.Data = map[string][]byte{dataKey: data}
		written, err = s.secrets.Update(ctx, next, metav1.UpdateOptions{})
	}
	if err != nil {
		return nil, fmt.Errorf("write Secret %s/%s: %w", s.namespace, SecretName, err)
	}
	return written, nil
}
