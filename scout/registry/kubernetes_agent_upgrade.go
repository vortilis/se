// kubernetes_agent_upgrade.go keeps the durable "agent upgrade required" mark
// of a registration. The hub no longer accepts the tunnel of
// an agent older than its tunnel protocol; such an agent still holds its
// control stream, and the replica that sees it sets the mark so the UI can say
// why the cluster is unreachable. The agent's first tunnel of the current
// protocol clears it. The mark is an annotation, written only when it
// changes, with the registration's resourceVersion as the compare-and-swap.
package registry

import (
	"context"
	"fmt"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
)

// SetAgentUpgradeRequired sets or clears the mark and reports whether it
// changed. A conflict re-reads and decides again, so two replicas racing
// leave the last decision in place, never a lost one.
func (s *KubernetesStore) SetAgentUpgradeRequired(ctx context.Context, clusterID string, required bool) (bool, error) {
	changed := false
	err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		changed = false
		current, err := s.registrations.Get(ctx, clusterID, metav1.GetOptions{})
		if err != nil {
			return err
		}
		annotations := current.GetAnnotations()
		if (annotations[agentUpgradeRequiredAnnotation] == "true") == required {
			return nil
		}
		updated := annotatedCopy(current, func(annotations map[string]string) map[string]string {
			if !required {
				delete(annotations, agentUpgradeRequiredAnnotation)
				return annotations
			}
			if annotations == nil {
				annotations = map[string]string{}
			}
			annotations[agentUpgradeRequiredAnnotation] = "true"
			return annotations
		})
		if _, err = s.registrations.Update(ctx, updated, metav1.UpdateOptions{}); err != nil {
			return err
		}
		changed = true
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("update agent upgrade mark of %s: %w", clusterID, err)
	}
	return changed, nil
}
