// kubernetes_enrollment_tokens.go persists hashed, bounded enrollment tokens
// as one Secret per token in the isolated registry namespace.
package registry

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
)

const (
	enrollmentTokenSecretPrefix         = "rct-"
	tokenSchemaVersionKey               = "schema-version"
	tokenHashKey                        = "token-hash"
	tokenKindKey                        = "kind"
	tokenExpiresAtKey                   = "expires-at"
	tokenMaxInstallationsKey            = "max-installations"
	tokenAuthorizedInstallationsKey     = "authorized-installation-hashes"
	tokenRecoveryClusterIDKey           = "recovery-cluster-id"
	tokenRecoveryFingerprintKey         = "recovery-cluster-fingerprint"
	tokenRecoveryIdentityRevisionKey    = "recovery-identity-revision"
	tokenRecoveryLifecycleGenerationKey = "recovery-lifecycle-generation"
	tokenCreatedByKey                   = "created-by"
	enrollmentTokenLabel                = "agents.vortilis.com/enrollment-token"
	legacyEnrollmentTokenSchemaVersion  = "1"
	enrollmentTokenSchemaVersion        = "2"
	// enrollmentTokenVersionPrefix starts every token the hub makes.
	enrollmentTokenVersionPrefix = "v1."
)

// CreateEnrollmentToken generates a 256-bit bearer secret and persists only
// its digest and bounded authorization state.
func (s *KubernetesStore) CreateEnrollmentToken(ctx context.Context, request EnrollmentTokenRequest) (EnrollmentToken, error) {
	recoveryFingerprint, err := s.validateEnrollmentTokenRequest(ctx, &request)
	if err != nil {
		return EnrollmentToken{}, err
	}

	id, value, digest, err := s.generateEnrollmentToken()
	if err != nil {
		return EnrollmentToken{}, err
	}
	expiresAt := s.now().UTC().Add(request.TTL)
	secret := s.enrollmentTokenSecret(request, recoveryFingerprint, id, digest, expiresAt)
	if _, err := s.secrets.Create(ctx, secret, metav1.CreateOptions{}); err != nil {
		return EnrollmentToken{}, fmt.Errorf("create enrollment token: %w", err)
	}
	return EnrollmentToken{
		ID: id, Value: value, ExpiresAt: expiresAt,
		MaxInstallations: request.MaxInstallations,
		Kind:             request.Kind, RecoveryClusterID: request.RecoveryClusterID,
	}, nil
}

func (s *KubernetesStore) validateEnrollmentTokenRequest(
	ctx context.Context,
	request *EnrollmentTokenRequest,
) (string, error) {
	if request.TTL <= 0 || request.MaxInstallations <= 0 {
		return "", fmt.Errorf("%w: token TTL and installation limit must be positive", ErrInvalidRegistrationInput)
	}
	if request.Kind != EnrollmentTokenKindStandard && request.Kind != EnrollmentTokenKindRecovery {
		return "", fmt.Errorf("%w: unsupported enrollment token kind", ErrInvalidRegistrationInput)
	}
	if request.Kind == EnrollmentTokenKindRecovery {
		return s.validateRecoveryTokenRequest(ctx, request)
	}
	if request.RecoveryClusterID != "" {
		return "", fmt.Errorf("%w: standard token cannot target a cluster", ErrInvalidRegistrationInput)
	}
	return "", nil
}

func (s *KubernetesStore) validateRecoveryTokenRequest(
	ctx context.Context,
	request *EnrollmentTokenRequest,
) (string, error) {
	if request.RecoveryClusterID == "" ||
		request.RecoveryClusterID != strings.TrimSpace(request.RecoveryClusterID) ||
		request.MaxInstallations != 1 {
		return "", fmt.Errorf("%w: recovery token requires one target cluster", ErrInvalidRegistrationInput)
	}
	registration, err := s.Get(ctx, request.RecoveryClusterID)
	if err != nil {
		return "", err
	}
	if registration.ClusterID != request.RecoveryClusterID {
		return "", fmt.Errorf("%w: recovery cluster ID must be canonical", ErrInvalidRegistrationInput)
	}
	request.RecoveryClusterID = registration.ClusterID
	request.RecoveryIdentityRevision = registration.IdentityRevision
	request.RecoveryLifecycleGeneration = registration.LifecycleGeneration
	return registration.Identity.ClusterFingerprint, nil
}

func (s *KubernetesStore) generateEnrollmentToken() (string, string, [sha256.Size]byte, error) {
	idBytes := make([]byte, 16)
	secretBytes := make([]byte, 32)
	if _, err := io.ReadFull(s.random, idBytes); err != nil {
		return "", "", [sha256.Size]byte{}, fmt.Errorf("generate enrollment token ID: %w", err)
	}
	if _, err := io.ReadFull(s.random, secretBytes); err != nil {
		return "", "", [sha256.Size]byte{}, fmt.Errorf("generate enrollment token secret: %w", err)
	}
	id := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(idBytes))
	value := enrollmentTokenVersionPrefix + id + "." + base64.RawURLEncoding.EncodeToString(secretBytes)
	digest := sha256.Sum256([]byte(value))
	return id, value, digest, nil
}

func (s *KubernetesStore) enrollmentTokenSecret(
	request EnrollmentTokenRequest,
	recoveryFingerprint string,
	id string,
	digest [sha256.Size]byte,
	expiresAt time.Time,
) *corev1.Secret {
	authorized, _ := json.Marshal([]string{})
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      enrollmentTokenSecretPrefix + id,
			Namespace: s.namespace,
			Labels: map[string]string{
				enrollmentTokenLabel: "true",
				managedByLabel:       managedByValue,
			},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			tokenSchemaVersionKey:               []byte(enrollmentTokenSchemaVersion),
			tokenHashKey:                        []byte(hex.EncodeToString(digest[:])),
			tokenKindKey:                        []byte(request.Kind),
			tokenExpiresAtKey:                   []byte(expiresAt.Format(time.RFC3339Nano)),
			tokenMaxInstallationsKey:            []byte(strconv.Itoa(request.MaxInstallations)),
			tokenAuthorizedInstallationsKey:     authorized,
			tokenRecoveryClusterIDKey:           []byte(request.RecoveryClusterID),
			tokenRecoveryFingerprintKey:         []byte(recoveryFingerprint),
			tokenRecoveryIdentityRevisionKey:    []byte(strconv.FormatUint(request.RecoveryIdentityRevision, 10)),
			tokenRecoveryLifecycleGenerationKey: []byte(strconv.FormatUint(request.RecoveryLifecycleGeneration, 10)),
			tokenCreatedByKey:                   []byte(request.CreatedBy),
		},
	}
}

// RevokeEnrollmentToken deletes the token state. Already absent tokens are an
// idempotent success; issued agent certificates remain untouched.
func (s *KubernetesStore) RevokeEnrollmentToken(ctx context.Context, tokenID string) error {
	if !validEnrollmentTokenID(tokenID) {
		return fmt.Errorf("%w: token_id is malformed", ErrInvalidRegistrationInput)
	}
	err := s.secrets.Delete(ctx, enrollmentTokenSecretPrefix+tokenID, metav1.DeleteOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("revoke enrollment token: %w", err)
	}
	return nil
}

// AuthorizeEnrollment verifies the bearer secret and atomically accounts for
// one unique installation hash. A revoke linearizes at Secret deletion: an
// authorization whose CAS completed first may finish, later calls cannot.
func (s *KubernetesStore) AuthorizeEnrollment(ctx context.Context, rawToken, installationID, fingerprint string) (EnrollmentAuthorization, error) {
	tokenID, ok := enrollmentTokenID(rawToken)
	if !ok {
		return EnrollmentAuthorization{}, ErrInvalidEnrollmentToken
	}
	installationIDHash := installationHash(installationID)
	var authorization EnrollmentAuthorization
	err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		var err error
		authorization, err = s.authorizeEnrollmentAttempt(
			ctx, tokenID, rawToken, installationIDHash, fingerprint,
		)
		return err
	})
	if err != nil {
		return EnrollmentAuthorization{}, err
	}
	return authorization, nil
}

func (s *KubernetesStore) authorizeEnrollmentAttempt(
	ctx context.Context,
	tokenID, rawToken, installationIDHash, fingerprint string,
) (EnrollmentAuthorization, error) {
	secret, err := s.secrets.Get(ctx, enrollmentTokenSecretPrefix+tokenID, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return EnrollmentAuthorization{}, ErrInvalidEnrollmentToken
	}
	if err != nil {
		return EnrollmentAuthorization{}, err
	}
	state, err := decodeEnrollmentTokenSecret(secret)
	if err != nil {
		return EnrollmentAuthorization{}, err
	}
	if !s.validEnrollmentTokenState(state, rawToken) {
		return EnrollmentAuthorization{}, ErrInvalidEnrollmentToken
	}
	if state.kind == EnrollmentTokenKindRecovery && state.recoveryFingerprint != fingerprint {
		return EnrollmentAuthorization{}, ErrRecoveryFingerprint
	}
	if state.kind == EnrollmentTokenKindRecovery && (state.recoveryIdentityRevision == 0 || state.recoveryLifecycleGeneration == 0) {
		return EnrollmentAuthorization{}, ErrStaleAgentLifecycle
	}
	// Before a slot is spent: a removed installation must not use one up.
	if err := s.checkInstallationNotRemoved(ctx, installationIDHash); err != nil {
		return EnrollmentAuthorization{}, err
	}
	if err := s.accountEnrollmentInstallation(ctx, secret, &state, installationIDHash); err != nil {
		return EnrollmentAuthorization{}, err
	}
	return EnrollmentAuthorization{
		TokenID: tokenID, Kind: state.kind, RecoveryClusterID: state.recoveryClusterID,
		RecoveryIdentityRevision:    state.recoveryIdentityRevision,
		RecoveryLifecycleGeneration: state.recoveryLifecycleGeneration,
	}, nil
}

func (s *KubernetesStore) validEnrollmentTokenState(state persistedEnrollmentToken, rawToken string) bool {
	digest := sha256.Sum256([]byte(rawToken))
	persisted, err := hex.DecodeString(state.hash)
	return err == nil && len(persisted) == sha256.Size &&
		subtle.ConstantTimeCompare(persisted, digest[:]) == 1 && s.now().Before(state.expiresAt)
}

func (s *KubernetesStore) accountEnrollmentInstallation(
	ctx context.Context,
	secret *corev1.Secret,
	state *persistedEnrollmentToken,
	installationIDHash string,
) error {
	index := sort.SearchStrings(state.authorizedHashes, installationIDHash)
	if index < len(state.authorizedHashes) && state.authorizedHashes[index] == installationIDHash {
		return s.updateEnrollmentToken(ctx, secret.DeepCopy())
	}
	if len(state.authorizedHashes) >= state.maxInstallations {
		return ErrEnrollmentTokenExhausted
	}
	state.authorizedHashes = append(state.authorizedHashes, installationIDHash)
	sort.Strings(state.authorizedHashes)
	encoded, err := json.Marshal(state.authorizedHashes)
	if err != nil {
		return err
	}
	updated := secret.DeepCopy()
	updated.Data[tokenAuthorizedInstallationsKey] = encoded
	return s.updateEnrollmentToken(ctx, updated)
}

func (s *KubernetesStore) updateEnrollmentToken(ctx context.Context, secret *corev1.Secret) error {
	_, err := s.secrets.Update(ctx, secret, metav1.UpdateOptions{})
	if apierrors.IsNotFound(err) {
		return ErrInvalidEnrollmentToken
	}
	return err
}

// CleanupExpiredEnrollmentTokens removes expired token state in bounded list
// pages, plus recovery tokens whose registration was removed.
// Corrupt entries fail closed and are retained for operator inspection; other
// entries in the same pass are still removed. Removed-installation marks are
// permanent and never touched here.
func (s *KubernetesStore) CleanupExpiredEnrollmentTokens(ctx context.Context, pageSize int64) (int, error) {
	if pageSize <= 0 || pageSize > 1000 {
		return 0, fmt.Errorf("%w: token cleanup page size must be between 1 and 1000", ErrInvalidRegistrationInput)
	}
	selector := enrollmentTokenLabel + "=true"
	removed := 0
	var firstErr error
	var continueToken string
	for {
		list, err := s.secrets.List(ctx, metav1.ListOptions{LabelSelector: selector, Limit: pageSize, Continue: continueToken})
		if err != nil {
			return removed, fmt.Errorf("list enrollment tokens for cleanup: %w", err)
		}
		pageRemoved, pageErr := s.cleanupEnrollmentTokenPage(ctx, list.Items)
		removed += pageRemoved
		if firstErr == nil {
			firstErr = pageErr
		}
		continueToken = list.Continue
		if continueToken == "" {
			return removed, firstErr
		}
	}
}

func (s *KubernetesStore) cleanupEnrollmentTokenPage(ctx context.Context, secrets []corev1.Secret) (int, error) {
	removed := 0
	var firstErr error
	for index := range secrets {
		deleted, err := s.cleanupEnrollmentToken(ctx, &secrets[index])
		if deleted {
			removed++
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return removed, firstErr
}

func (s *KubernetesStore) cleanupEnrollmentToken(ctx context.Context, secret *corev1.Secret) (bool, error) {
	state, err := decodeEnrollmentTokenSecret(secret)
	if err != nil {
		return false, fmt.Errorf("inspect enrollment token %s for cleanup: %w", secret.Name, err)
	}
	if s.now().Before(state.expiresAt) {
		if state.kind != EnrollmentTokenKindRecovery {
			return false, nil
		}
		// A recovery token outlives its registration only when Remove's own
		// sweep failed or raced a token creation; it can authorize nothing.
		_, err := s.registrations.Get(ctx, state.recoveryClusterID, metav1.GetOptions{})
		if !apierrors.IsNotFound(err) {
			return false, err
		}
	}
	err = s.secrets.Delete(ctx, secret.Name, metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &secret.UID, ResourceVersion: &secret.ResourceVersion},
	})
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("delete stale enrollment token %s: %w", secret.Name, err)
	}
	return true, nil
}

type persistedEnrollmentToken struct {
	hash                        string
	kind                        EnrollmentTokenKind
	expiresAt                   time.Time
	maxInstallations            int
	authorizedHashes            []string
	recoveryClusterID           string
	recoveryFingerprint         string
	recoveryIdentityRevision    uint64
	recoveryLifecycleGeneration uint64
}

func decodeEnrollmentTokenSecret(secret *corev1.Secret) (persistedEnrollmentToken, error) {
	if secret == nil {
		return persistedEnrollmentToken{}, fmt.Errorf("%w: enrollment token schema is missing or unsupported", ErrRegistryInvariant)
	}
	schemaVersion := string(secret.Data[tokenSchemaVersionKey])
	if schemaVersion != enrollmentTokenSchemaVersion && schemaVersion != legacyEnrollmentTokenSchemaVersion {
		return persistedEnrollmentToken{}, fmt.Errorf("%w: enrollment token schema is missing or unsupported", ErrRegistryInvariant)
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, string(secret.Data[tokenExpiresAtKey]))
	if err != nil {
		return persistedEnrollmentToken{}, fmt.Errorf("%w: enrollment token expiry is invalid", ErrRegistryInvariant)
	}
	maxInstallations, err := strconv.Atoi(string(secret.Data[tokenMaxInstallationsKey]))
	if err != nil || maxInstallations <= 0 {
		return persistedEnrollmentToken{}, fmt.Errorf("%w: enrollment token limit is invalid", ErrRegistryInvariant)
	}
	authorized, err := decodeAuthorizedInstallations(secret, maxInstallations)
	if err != nil {
		return persistedEnrollmentToken{}, err
	}
	kind, recoveryClusterID, recoveryFingerprint, recoveryIdentityRevision, recoveryLifecycleGeneration, err := decodeEnrollmentTokenBinding(secret, maxInstallations, schemaVersion)
	if err != nil {
		return persistedEnrollmentToken{}, err
	}
	return persistedEnrollmentToken{
		hash: string(secret.Data[tokenHashKey]), kind: kind, expiresAt: expiresAt,
		maxInstallations: maxInstallations, authorizedHashes: authorized,
		recoveryClusterID:           recoveryClusterID,
		recoveryFingerprint:         recoveryFingerprint,
		recoveryIdentityRevision:    recoveryIdentityRevision,
		recoveryLifecycleGeneration: recoveryLifecycleGeneration,
	}, nil
}

func decodeAuthorizedInstallations(secret *corev1.Secret, maxInstallations int) ([]string, error) {
	var authorized []string
	if err := json.Unmarshal(secret.Data[tokenAuthorizedInstallationsKey], &authorized); err != nil {
		return nil, fmt.Errorf("%w: enrollment token accounting is invalid", ErrRegistryInvariant)
	}
	sort.Strings(authorized)
	if len(authorized) > maxInstallations {
		return nil, fmt.Errorf("%w: enrollment token accounting exceeds its limit", ErrRegistryInvariant)
	}
	for index, hash := range authorized {
		if !validInstallationHash(hash) || (index > 0 && authorized[index-1] == hash) {
			return nil, fmt.Errorf("%w: enrollment token accounting contains an invalid installation hash", ErrRegistryInvariant)
		}
	}
	return authorized, nil
}

func decodeEnrollmentTokenBinding(
	secret *corev1.Secret,
	maxInstallations int,
	schemaVersion string,
) (EnrollmentTokenKind, string, string, uint64, uint64, error) {
	kind := EnrollmentTokenKind(secret.Data[tokenKindKey])
	if kind != EnrollmentTokenKindStandard && kind != EnrollmentTokenKindRecovery {
		return "", "", "", 0, 0, fmt.Errorf("%w: enrollment token kind is invalid", ErrRegistryInvariant)
	}
	clusterID := string(secret.Data[tokenRecoveryClusterIDKey])
	fingerprint := string(secret.Data[tokenRecoveryFingerprintKey])
	identityRevision, identityErr := strconv.ParseUint(string(secret.Data[tokenRecoveryIdentityRevisionKey]), 10, 64)
	lifecycleGeneration, lifecycleErr := strconv.ParseUint(string(secret.Data[tokenRecoveryLifecycleGenerationKey]), 10, 64)
	if kind == EnrollmentTokenKindRecovery {
		if clusterID == "" || fingerprint == "" || maxInstallations != 1 ||
			!validEnrollmentTokenEpoch(schemaVersion, identityRevision, lifecycleGeneration, identityErr, lifecycleErr, true) {
			return "", "", "", 0, 0, fmt.Errorf("%w: enrollment token recovery binding is invalid", ErrRegistryInvariant)
		}
		return kind, clusterID, fingerprint, identityRevision, lifecycleGeneration, nil
	}
	if clusterID != "" || fingerprint != "" ||
		!validEnrollmentTokenEpoch(schemaVersion, identityRevision, lifecycleGeneration, identityErr, lifecycleErr, false) {
		return "", "", "", 0, 0, fmt.Errorf("%w: enrollment token recovery binding is invalid", ErrRegistryInvariant)
	}
	return kind, clusterID, fingerprint, identityRevision, lifecycleGeneration, nil
}

func validEnrollmentTokenEpoch(schemaVersion string, identityRevision, lifecycleGeneration uint64, identityErr, lifecycleErr error, recovery bool) bool {
	if schemaVersion == legacyEnrollmentTokenSchemaVersion {
		return identityErr != nil && lifecycleErr != nil
	}
	if identityErr != nil || lifecycleErr != nil {
		return false
	}
	if recovery {
		return identityRevision > 0 && lifecycleGeneration > 0
	}
	return identityRevision == 0 && lifecycleGeneration == 0
}

func validInstallationHash(hash string) bool {
	if len(hash) != 52 {
		return false
	}
	for _, char := range hash {
		if (char < 'a' || char > 'z') && (char < '2' || char > '7') {
			return false
		}
	}
	return true
}

// enrollmentTokenID finds the record of a token: a token the hub made carries
// its ID, one made outside the hub (kubernetes_enrollment_requests.go) is
// recorded under its digest.
func enrollmentTokenID(raw string) (string, bool) {
	if strings.HasPrefix(raw, enrollmentTokenVersionPrefix) {
		return parseEnrollmentToken(raw)
	}
	if !validRequestToken(raw) {
		return "", false
	}
	return requestedTokenID(sha256.Sum256([]byte(raw))), true
}

func parseEnrollmentToken(raw string) (string, bool) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] != "v1" || !validEnrollmentTokenID(parts[1]) {
		return "", false
	}
	secret, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(secret) != 32 {
		return "", false
	}
	return parts[1], true
}

func validEnrollmentTokenID(id string) bool {
	if len(id) != 26 {
		return false
	}
	for _, char := range id {
		if (char < 'a' || char > 'z') && (char < '2' || char > '7') {
			return false
		}
	}
	return true
}
