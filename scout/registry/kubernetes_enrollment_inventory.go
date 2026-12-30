// kubernetes_enrollment_inventory.go lists persisted enrollment tokens for the
// admin inventory. It reads the same Secrets as authorization but
// projects only non-secret state: the digest and the authorized installation
// hashes never leave this file, only the hash count does.
package registry

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// maxEnrollmentTokenCreatorLength bounds the stored and listed creator
// (boundedCreator applies it on create and on read).
const maxEnrollmentTokenCreatorLength = 320

// ListEnrollmentTokens returns one Kubernetes list page of token Secrets in
// list (name) order. pageSize must already be bounded by the caller.
func (s *KubernetesStore) ListEnrollmentTokens(ctx context.Context, pageSize int64, continueToken string) (EnrollmentTokenPage, error) {
	if pageSize <= 0 {
		return EnrollmentTokenPage{}, fmt.Errorf("%w: token list page size must be positive", ErrInvalidRegistrationInput)
	}
	list, err := s.secrets.List(ctx, metav1.ListOptions{
		LabelSelector: enrollmentTokenLabel + "=true", Limit: pageSize, Continue: continueToken,
	})
	if err != nil {
		return EnrollmentTokenPage{}, fmt.Errorf("list enrollment tokens: %w", err)
	}
	page := EnrollmentTokenPage{Tokens: make([]EnrollmentTokenInfo, 0, len(list.Items)), Continue: list.Continue}
	for index := range list.Items {
		info, ok := enrollmentTokenInfo(&list.Items[index])
		if !ok {
			page.Skipped++
			continue
		}
		page.Tokens = append(page.Tokens, info)
	}
	return page, nil
}

// enrollmentTokenInfo decodes through the authorization decoder, so the
// inventory never shows a token that authorization would reject as corrupt.
func enrollmentTokenInfo(secret *corev1.Secret) (EnrollmentTokenInfo, bool) {
	id, found := strings.CutPrefix(secret.Name, enrollmentTokenSecretPrefix)
	if !found || !validEnrollmentTokenID(id) {
		return EnrollmentTokenInfo{}, false
	}
	state, err := decodeEnrollmentTokenSecret(secret)
	if err != nil || !utf8.ValidString(state.recoveryClusterID) {
		return EnrollmentTokenInfo{}, false
	}
	return EnrollmentTokenInfo{
		ID: id, Kind: state.kind, RecoveryClusterID: state.recoveryClusterID,
		CreatedBy: boundedCreator(string(secret.Data[tokenCreatedByKey])),
		CreatedAt: secret.CreationTimestamp.UTC(), ExpiresAt: state.expiresAt.UTC(),
		MaxInstallations: state.maxInstallations, UsedInstallations: len(state.authorizedHashes),
	}, true
}

var _ EnrollmentTokenInventory = (*KubernetesStore)(nil)
