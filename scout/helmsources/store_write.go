// store_write.go changes the list, and the Artifact Hub switch kept beside
// it (ArtifactHubKey), for the admin API. Every change starts
// from a fresh Get, never from the replica's copy, so a lagging watch cannot
// drop another admin's change; the Update carries the read resourceVersion
// and a conflict is retried from a new Get until WriteTimeout. A change is
// one source by name, so a retry against newer data still means what the
// admin asked (a source renamed or removed meanwhile is ErrNotFound). An
// unreadable stored document is never written over. The Secret is created on
// the first change; the written object is published at once, so the replica
// that answered shows the change before its watch event arrives.
package helmsources

import (
	"context"
	"fmt"
	"strconv"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"vortilis.com/vorpilot/internal/enterprise/labels"
)

// Save adds or changes a source. Errors: ErrInvalid, ErrNotFound,
// ErrUnreadable, or a wrapped API error.
func (s *Store) Save(ctx context.Context, change Change) error {
	return s.update(ctx, func(list []Entry) ([]Entry, error) { return apply(list, change) })
}

// Remove removes the source name; a source the list does not have is
// ErrNotFound.
func (s *Store) Remove(ctx context.Context, name string) error {
	return s.update(ctx, func(list []Entry) ([]Entry, error) {
		next, found := remove(list, name)
		if !found {
			return nil, fmt.Errorf("%w: %q", ErrNotFound, name)
		}
		return next, nil
	})
}

// SetArtifactHub switches Artifact Hub on or off. It writes its own key only:
// the list stays as it is, readable or not.
func (s *Store) SetArtifactHub(ctx context.Context, on bool) error {
	return s.writeKey(ctx, func(*corev1.Secret) (string, []byte, error) {
		return ArtifactHubKey, []byte(strconv.FormatBool(on)), nil
	})
}

// update reads, changes and writes the list, retrying conflicts.
func (s *Store) update(ctx context.Context, change func([]Entry) ([]Entry, error)) error {
	return s.writeKey(ctx, func(base *corev1.Secret) (string, []byte, error) {
		var list []Entry
		if base != nil {
			var err error
			if list, err = decode(base.Data[DataKey]); err != nil {
				return "", nil, err
			}
		}
		next, err := change(list)
		if err != nil {
			return "", nil, err
		}
		data, err := encode(next)
		return DataKey, data, err
	})
}

// writeKey reads the Secret (nil when it does not exist), has value say what
// one data key becomes, and writes it, retrying conflicts from a new read.
func (s *Store) writeKey(ctx context.Context, value func(base *corev1.Secret) (string, []byte, error)) error {
	ctx, cancel := context.WithTimeout(ctx, s.opts.WriteTimeout)
	defer cancel()
	for {
		base, err := s.secrets.Get(ctx, SecretName, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			base, err = nil, nil
		}
		if err != nil {
			return fmt.Errorf("get Secret %s/%s: %w", s.namespace, SecretName, err)
		}
		key, data, err := value(base)
		if err != nil {
			return err
		}
		written, err := s.write(ctx, base, key, data)
		if err == nil {
			s.publish(written, "")
			return nil
		}
		// Lost to another writer (a concurrent change, a Create racing ours, a
		// deletion between Get and Update): read again.
		if !apierrors.IsConflict(err) && !apierrors.IsAlreadyExists(err) && !(base != nil && apierrors.IsNotFound(err)) {
			return err
		}
		if ctx.Err() != nil {
			return fmt.Errorf("change chart sources: %w (last conflict: %v)", ctx.Err(), err)
		}
	}
}

// write sets key to data: Creates the Secret when base is nil, else Updates
// a copy of base (its other keys kept).
func (s *Store) write(ctx context.Context, base *corev1.Secret, key string, data []byte) (*corev1.Secret, error) {
	if base == nil {
		created, err := s.secrets.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name: SecretName, Namespace: s.namespace,
				Labels: map[string]string{labels.ManagedByKey: labels.ManagedByValue},
			},
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{key: data},
		}, metav1.CreateOptions{})
		if err != nil {
			return nil, fmt.Errorf("create Secret %s/%s: %w", s.namespace, SecretName, err)
		}
		return created, nil
	}
	next := base.DeepCopy()
	if next.Data == nil {
		next.Data = map[string][]byte{}
	}
	next.Data[key] = data
	updated, err := s.secrets.Update(ctx, next, metav1.UpdateOptions{})
	if err != nil {
		return nil, fmt.Errorf("update Secret %s/%s: %w", s.namespace, SecretName, err)
	}
	return updated, nil
}
