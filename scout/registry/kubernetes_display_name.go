// kubernetes_display_name.go keeps the two names of an agent cluster.
// spec.displayName is the agent's own (its
// agent.displayName): written at enrollment and again whenever the agent
// reports another one on a Control stream. The hub's override is the
// displayNameOverrideAnnotation: an admin's rename, which takes the agent's
// name's place until it is cleared. decodeRegistration publishes the override
// when there is one. Both writes happen only on a change, with the
// registration's resourceVersion as the compare-and-swap.
//
// During an agent rollout old and new processes connect side by side, so
// reports are ordered by the reporting process's start time
// (agentDisplayNameStartedAnnotation): a report from a process older than the
// one recorded changes nothing, so an old process reconnecting cannot bring
// back the previous name.
package registry

import (
	"context"
	"fmt"
	"strconv"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/util/retry"
)

// maxStartedAhead is how far an agent's clock may run ahead of the hub's.
const maxStartedAhead = 5 * time.Minute

// SetAgentDisplayName records the name an agent process reports, with the
// process's start time (Unix nanoseconds; 0 = unknown), and whether the name
// changed. An empty name changes nothing: an agent without a configured name
// keeps the one it enrolled with. A report older than the recorded one is
// ignored; a newer one with the same name moves only the recorded start time.
// An unordered report (0) never overrides an ordered one. A start time ahead of
// the hub's clock counts as maxStartedAhead from now, a recorded one as unknown:
// otherwise an agent whose clock was once wrong could never be renamed.
func (s *KubernetesStore) SetAgentDisplayName(ctx context.Context, clusterID, name string, startedAt int64) (bool, error) {
	if name == "" {
		return false, nil
	}
	if err := ValidateDisplayName(name); err != nil {
		return false, err
	}
	latest := s.now().Add(maxStartedAhead).UnixNano()
	startedAt = min(startedAt, latest)
	changed := false
	err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		changed = false
		current, err := s.registrations.Get(ctx, clusterID, metav1.GetOptions{})
		if err != nil {
			return err
		}
		// The typed copy is the store's way to edit a live read:
		// the unstructured object itself is never written to.
		typed, err := registrationResourceFromUnstructured(current)
		if err != nil {
			return fmt.Errorf("%w: registration %s: %v", ErrRegistryInvariant, clusterID, err)
		}
		recorded := typed.Spec.DisplayName
		recordedStarted := parseStartedAt(typed.Annotations[agentDisplayNameStartedAnnotation])
		if recordedStarted > latest {
			recordedStarted = 0
		}
		newer := startedAt > recordedStarted
		switch {
		case startedAt < recordedStarted, startedAt == 0 && recordedStarted > 0:
			return nil // an older process, or an unordered report against an ordered one
		case recorded == name && !newer:
			return nil
		}
		typed.Spec.DisplayName = name
		if newer {
			if typed.Annotations == nil {
				typed.Annotations = map[string]string{}
			}
			typed.Annotations[agentDisplayNameStartedAnnotation] = strconv.FormatInt(startedAt, 10)
		}
		object, err := runtime.DefaultUnstructuredConverter.ToUnstructured(typed)
		if err != nil {
			return err
		}
		if _, err = s.registrations.Update(ctx, &unstructured.Unstructured{Object: object}, metav1.UpdateOptions{}); err != nil {
			return err
		}
		changed = recorded != name
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("update agent display name of %s: %w", clusterID, err)
	}
	return changed, nil
}

// parseStartedAt reads the recorded start time; absent or unreadable is 0
// (unknown), which any ordered report supersedes.
func parseStartedAt(value string) int64 {
	started, err := strconv.ParseInt(value, 10, 64)
	if err != nil || started < 0 {
		return 0
	}
	return started
}

// SetDisplayNameOverride sets (a non-empty name) or clears (empty) the hub's
// override and returns the registration as stored afterwards.
func (s *KubernetesStore) SetDisplayNameOverride(ctx context.Context, clusterID, name string) (Registration, error) {
	if name != "" {
		if err := ValidateDisplayName(name); err != nil {
			return Registration{}, err
		}
	}
	var result Registration
	err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current, err := s.registrations.Get(ctx, clusterID, metav1.GetOptions{})
		if err != nil {
			return err
		}
		if current.GetAnnotations()[displayNameOverrideAnnotation] == name {
			result, err = decodeRegistration(current)
			return err
		}
		updated := annotatedCopy(current, func(annotations map[string]string) map[string]string {
			if name == "" {
				delete(annotations, displayNameOverrideAnnotation)
				return annotations
			}
			if annotations == nil {
				annotations = map[string]string{}
			}
			annotations[displayNameOverrideAnnotation] = name
			return annotations
		})
		stored, err := s.registrations.Update(ctx, updated, metav1.UpdateOptions{})
		if err != nil {
			return err
		}
		result, err = decodeRegistration(stored)
		return err
	})
	if err != nil {
		return Registration{}, fmt.Errorf("update display name override of %s: %w", clusterID, err)
	}
	return result, nil
}
