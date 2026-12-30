// kubernetes_agent_identity.go implements targeted installation recovery and
// bounded agent certificate metadata in the registry namespace.
package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/util/retry"
	"k8s.io/utils/ptr"
)

const (
	agentCredentialSecretPrefix    = "rca-"
	agentCredentialSchemaKey       = "schema-version"
	agentCredentialRevisionKey     = "identity-revision"
	agentCredentialGenerationKey   = "lifecycle-generation"
	agentCertificatesKey           = "certificates.json"
	legacyAgentCredentialSchema    = "1"
	previousAgentCredentialSchema  = "2"
	agentCredentialSchema          = "3"
	recoverySupersededClaimKey     = "agents.vortilis.com/superseded-installation-claim"
	recoverySupersededClaimUIDKey  = "agents.vortilis.com/superseded-installation-claim-uid"
	recoveryLifecycleGenerationKey = "agents.vortilis.com/recovery-lifecycle-generation"
)

// RecoverRegistration replaces the current immutable claim object/reference
// under an explicit cluster-bound recovery authorization. The fingerprint and
// stable cluster ID/route host do not change.
func (s *KubernetesStore) RecoverRegistration(ctx context.Context, targetClusterID string, request RecoveryRequest) (Registration, error) {
	if s.recoveryReconcileTimeout <= 0 {
		return Registration{}, fmt.Errorf("%w: recovery reconcile timeout is not configured", ErrRegistryInvariant)
	}
	resolveRequest, err := validateResolveRequest(request.ResolveRequest)
	if err != nil {
		return Registration{}, err
	}
	request.ResolveRequest = resolveRequest
	targetResource, err := s.registrations.Get(ctx, targetClusterID, metav1.GetOptions{})
	if err != nil {
		return Registration{}, err
	}
	target, err := decodeRegistration(targetResource)
	if err != nil {
		return Registration{}, err
	}
	if targetResource.GetAnnotations()[recoverySupersededClaimKey] != "" {
		if err := s.finalizeRecovery(ctx, targetResource, target.CredentialSecretName); err != nil {
			return Registration{}, err
		}
		targetResource, err = s.registrations.Get(ctx, targetClusterID, metav1.GetOptions{})
		if err != nil {
			return Registration{}, err
		}
		target, err = decodeRegistration(targetResource)
		if err != nil {
			return Registration{}, err
		}
	}
	if target.Identity.ClusterFingerprint != request.ClusterFingerprint {
		return Registration{}, ErrRecoveryFingerprint
	}
	if err := s.validateAgentCredentialSchemaForRecovery(ctx, target); err != nil {
		return Registration{}, err
	}
	newHash := installationHash(request.InstallationID)
	if request.ExpectedIdentityRevision == 0 || request.ExpectedLifecycleGeneration == 0 {
		return Registration{}, ErrRegistryInvariant
	}
	if target.IdentityRevision == request.ExpectedIdentityRevision+1 &&
		target.LifecycleGeneration == request.ExpectedLifecycleGeneration+1 &&
		target.Phase == RegistrationPhasePending &&
		target.Identity.InstallationIDHash == newHash {
		return target, nil
	}
	if target.IdentityRevision != request.ExpectedIdentityRevision || target.LifecycleGeneration != request.ExpectedLifecycleGeneration {
		return Registration{}, ErrStaleAgentLifecycle
	}
	if target.IdentityRevision >= maxPersistedRevision || target.LifecycleGeneration >= maxPersistedRevision {
		return Registration{}, fmt.Errorf("%w: registration trust epoch is exhausted", ErrRegistryInvariant)
	}

	newClaimName := claimSecretPrefix + newHash
	claimCreated := false
	claim, getErr := s.secrets.Get(ctx, newClaimName, metav1.GetOptions{})
	if apierrors.IsNotFound(getErr) {
		claim = &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name: newClaimName, Namespace: s.namespace,
				Labels:          map[string]string{installationHashLabel: newHash, managedByLabel: managedByValue},
				OwnerReferences: []metav1.OwnerReference{registrationOwnerReference(targetResource)},
			},
			Immutable: ptr.To(true),
			Type:      corev1.SecretTypeOpaque,
			Data: map[string][]byte{
				secretSchemaVersionKey: []byte("1"), secretClusterIDKey: []byte(target.ClusterID),
				secretRouteHostKey: []byte(target.RouteHost), secretInstallationHashKey: []byte(newHash),
				secretFingerprintKey: []byte(target.Identity.ClusterFingerprint),
			},
		}
		claim, getErr = s.secrets.Create(ctx, claim, metav1.CreateOptions{})
		if apierrors.IsAlreadyExists(getErr) {
			claim, getErr = s.secrets.Get(ctx, newClaimName, metav1.GetOptions{})
		} else if getErr == nil {
			claimCreated = true
		}
	}
	if getErr != nil {
		return Registration{}, fmt.Errorf("create recovery installation claim: %w", getErr)
	}
	clusterID, routeHost, persistedHash, fingerprint, err := claimIdentity(claim)
	if err != nil || clusterID != target.ClusterID || routeHost != target.RouteHost || persistedHash != newHash || fingerprint != target.Identity.ClusterFingerprint {
		if claimCreated {
			_ = s.secrets.Delete(ctx, newClaimName, metav1.DeleteOptions{})
		}
		if err != nil {
			return Registration{}, err
		}
		return Registration{}, fmt.Errorf("%w: recovery claim is already bound to another identity", ErrIdentityConflict)
	}

	originalHash := target.Identity.InstallationIDHash
	originalClaimName := target.CredentialSecretName
	originalClaim, err := s.secrets.Get(ctx, originalClaimName, metav1.GetOptions{})
	if err != nil {
		return Registration{}, fmt.Errorf("read current installation claim for recovery: %w", err)
	}
	clusterID, routeHost, persistedHash, fingerprint, err = claimIdentity(originalClaim)
	if err != nil || clusterID != target.ClusterID || routeHost != target.RouteHost || persistedHash != originalHash || fingerprint != target.Identity.ClusterFingerprint {
		if err != nil {
			return Registration{}, err
		}
		return Registration{}, fmt.Errorf("%w: current installation claim does not match registration", ErrRegistryInvariant)
	}
	expectedRevision := target.IdentityRevision + 1
	expectedLifecycleGeneration := target.LifecycleGeneration + 1
	var updated *unstructured.Unstructured
	err = retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current, err := s.registrations.Get(ctx, target.ClusterID, metav1.GetOptions{})
		if err != nil {
			return err
		}
		typed, err := registrationResourceFromUnstructured(current)
		if err != nil {
			return err
		}
		currentRegistration, err := decodeRegistration(current)
		if err != nil {
			return err
		}
		journalGeneration, _ := strconv.ParseUint(typed.Annotations[recoveryLifecycleGenerationKey], 10, 64)
		committedSpec := typed.Spec.Identity.InstallationIDHash == newHash &&
			typed.Spec.SecretRef.Name == newClaimName &&
			uint64(max(typed.Spec.IdentityRevision, 1)) == expectedRevision
		if committedSpec && (journalGeneration == expectedLifecycleGeneration ||
			(currentRegistration.Phase == RegistrationPhasePending && currentRegistration.LifecycleGeneration == expectedLifecycleGeneration)) {
			updated = current
			return nil
		}
		if currentRegistration.IdentityRevision != request.ExpectedIdentityRevision ||
			currentRegistration.LifecycleGeneration != request.ExpectedLifecycleGeneration {
			return ErrStaleAgentLifecycle
		}
		if typed.Spec.Identity.InstallationIDHash != originalHash || typed.Spec.SecretRef.Name != originalClaimName || typed.Spec.Identity.ClusterFingerprint != request.ClusterFingerprint {
			return ErrIdentityConflict
		}
		typed.Spec.Identity.InstallationIDHash = newHash
		typed.Spec.SecretRef.Name = newClaimName
		typed.Spec.IdentityRevision = int64(expectedRevision)
		if typed.Labels == nil {
			typed.Labels = make(map[string]string)
		}
		typed.Labels[installationHashLabel] = newHash
		if typed.Annotations == nil {
			typed.Annotations = make(map[string]string)
		}
		typed.Annotations[recoverySupersededClaimKey] = originalClaimName
		typed.Annotations[recoverySupersededClaimUIDKey] = string(originalClaim.UID)
		typed.Annotations[recoveryLifecycleGenerationKey] = strconv.FormatUint(expectedLifecycleGeneration, 10)
		expectedRevision = uint64(typed.Spec.IdentityRevision)
		object, err := runtime.DefaultUnstructuredConverter.ToUnstructured(typed)
		if err != nil {
			return err
		}
		updated, err = s.registrations.Update(ctx, &unstructured.Unstructured{Object: object}, metav1.UpdateOptions{})
		return err
	})
	if err != nil {
		reconciled, committed, reconcileErr := s.reconcileRecoveryUpdate(ctx, target, newHash, newClaimName, expectedRevision, expectedLifecycleGeneration)
		if reconcileErr != nil {
			return Registration{}, fmt.Errorf("recover registration %s: update failed (%v), reconciliation failed: %w", target.ClusterID, err, reconcileErr)
		}
		if !committed {
			// The owner reference bounds an unused claim without risking deletion
			// after an update whose response was lost or raced another recovery.
			return Registration{}, fmt.Errorf("recover registration %s: %w", target.ClusterID, err)
		}
		updated = reconciled
	}
	if err := s.finalizeRecovery(ctx, updated, newClaimName); err != nil {
		return Registration{}, err
	}
	return s.Get(ctx, target.ClusterID)
}

// BindAgentCertificate persists a bounded set of current-revision certificate
// records. Both CR and Secret checks reject a bootstrap that raced recovery.
func (s *KubernetesStore) BindAgentCertificate(ctx context.Context, registration Registration, candidate AgentCertificateRecord, maxCertificates int) (AgentCertificateRecord, Registration, error) {
	if registration.ClusterID == "" || candidate.PublicKeyHash == "" || candidate.SerialNumber == "" || len(candidate.CertificatePEM) == 0 || len(candidate.CABundlePEM) == 0 || !candidate.ExpiresAt.After(s.now()) || maxCertificates <= 0 {
		return AgentCertificateRecord{}, Registration{}, fmt.Errorf("%w: incomplete agent certificate binding", ErrInvalidRegistrationInput)
	}
	secretName := agentCredentialSecretPrefix + registration.ClusterID
	linked, err := s.ensureAgentCredentialLink(ctx, registration, secretName)
	if err != nil {
		return AgentCertificateRecord{}, Registration{}, err
	}
	candidate.IdentityRevision = linked.IdentityRevision
	candidate.LifecycleGeneration = linked.LifecycleGeneration
	selected, err := s.bindCurrentCertificateRecord(ctx, linked, candidate, secretName, maxCertificates)
	if err != nil {
		return AgentCertificateRecord{}, Registration{}, err
	}
	current, err := s.Get(ctx, linked.ClusterID)
	if err != nil {
		return AgentCertificateRecord{}, Registration{}, err
	}
	if err := validateAgentTrustEpoch(current, linked); err != nil {
		return AgentCertificateRecord{}, Registration{}, err
	}
	return selected, current, nil
}

// AuthenticateAgentCertificate proves that the TLS leaf is the exact current
// persisted certificate for one non-revoked registration trust epoch.
func (s *KubernetesStore) AuthenticateAgentCertificate(ctx context.Context, certificate *x509.Certificate) (AgentPrincipal, Registration, error) {
	clusterID, publicKeyHash, serial, err := agentCertificateIdentity(certificate, s.now())
	if err != nil {
		return AgentPrincipal{}, Registration{}, err
	}
	registration, err := s.Get(ctx, clusterID)
	if apierrors.IsNotFound(err) {
		return AgentPrincipal{}, Registration{}, ErrInvalidAgentCertificate
	}
	if err != nil {
		return AgentPrincipal{}, Registration{}, err
	}
	if !allowsAgentCredentials(registration.Phase) || registration.AgentCredentialSecretName == "" {
		return AgentPrincipal{}, Registration{}, ErrInvalidAgentCertificate
	}
	secret, err := s.secrets.Get(ctx, registration.AgentCredentialSecretName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return AgentPrincipal{}, Registration{}, ErrInvalidAgentCertificate
	}
	if err != nil {
		return AgentPrincipal{}, Registration{}, err
	}
	revision, generation, records, _, err := decodeAgentCredentialDataForEpoch(secret)
	if err != nil {
		return AgentPrincipal{}, Registration{}, err
	}
	if revision != registration.IdentityRevision || generation != registration.LifecycleGeneration {
		return AgentPrincipal{}, Registration{}, ErrInvalidAgentCertificate
	}
	for _, record := range records {
		if record.IdentityRevision != revision || record.LifecycleGeneration != generation ||
			record.PublicKeyHash != publicKeyHash || record.SerialNumber != serial || !record.ExpiresAt.After(s.now()) {
			continue
		}
		persisted, parseErr := parseAgentCertificatePEM(record.CertificatePEM)
		if parseErr != nil {
			return AgentPrincipal{}, Registration{}, parseErr
		}
		if !bytes.Equal(persisted.Raw, certificate.Raw) || !record.ExpiresAt.Equal(certificate.NotAfter) {
			continue
		}
		caCertificate, parseErr := parseAgentCertificatePEM(record.CABundlePEM)
		if parseErr != nil {
			return AgentPrincipal{}, Registration{}, parseErr
		}
		caKeyHash, hashErr := certificatePublicKeyHash(caCertificate)
		if hashErr != nil {
			return AgentPrincipal{}, Registration{}, hashErr
		}
		return AgentPrincipal{
			ClusterID: clusterID, IdentityRevision: revision, LifecycleGeneration: generation,
			CertificateSerial: serial, PublicKeyHash: publicKeyHash, CAKeyHash: caKeyHash,
			IssuedAt: certificate.NotBefore, ExpiresAt: certificate.NotAfter,
		}, registration, nil
	}
	return AgentPrincipal{}, Registration{}, ErrInvalidAgentCertificate
}

// AgentCertificateKey reads the cluster ID, public-key hash and serial of an
// agent leaf without touching the API server. It authenticates nothing: use it
// only to recognize a connection before AuthenticateAgentCertificate runs.
func AgentCertificateKey(certificate *x509.Certificate, now time.Time) (clusterID, publicKeyHash, serial string, err error) {
	return agentCertificateIdentity(certificate, now)
}

func agentCertificateIdentity(certificate *x509.Certificate, now time.Time) (string, string, string, error) {
	if certificate == nil || certificate.SerialNumber == nil || now.Before(certificate.NotBefore) || !now.Before(certificate.NotAfter) || len(certificate.URIs) != 1 {
		return "", "", "", ErrInvalidAgentCertificate
	}
	identity := certificate.URIs[0]
	const prefix = "/agent/"
	if identity == nil || identity.Scheme != "spiffe" || identity.Host != "vortilis.com" ||
		identity.User != nil || identity.RawQuery != "" || identity.Fragment != "" || !strings.HasPrefix(identity.Path, prefix) {
		return "", "", "", ErrInvalidAgentCertificate
	}
	clusterID := strings.TrimPrefix(identity.Path, prefix)
	if clusterID == "" || strings.Contains(clusterID, "/") || identity.String() != "spiffe://vortilis.com/agent/"+clusterID {
		return "", "", "", ErrInvalidAgentCertificate
	}
	publicKeyHash, err := certificatePublicKeyHash(certificate)
	if err != nil {
		return "", "", "", ErrInvalidAgentCertificate
	}
	return clusterID, publicKeyHash, strings.ToLower(certificate.SerialNumber.Text(16)), nil
}

func certificatePublicKeyHash(certificate *x509.Certificate) (string, error) {
	if certificate == nil {
		return "", ErrInvalidAgentCertificate
	}
	publicKey, err := x509.MarshalPKIXPublicKey(certificate.PublicKey)
	if err != nil {
		return "", ErrInvalidAgentCertificate
	}
	hash := sha256.Sum256(publicKey)
	return hex.EncodeToString(hash[:]), nil
}

func parseAgentCertificatePEM(value []byte) (*x509.Certificate, error) {
	block, rest := pem.Decode(value)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return nil, fmt.Errorf("%w: persisted agent certificate PEM is invalid", ErrRegistryInvariant)
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: persisted agent certificate is invalid", ErrRegistryInvariant)
	}
	return certificate, nil
}

func (s *KubernetesStore) ensureAgentCredentialLink(ctx context.Context, expected Registration, secretName string) (Registration, error) {
	var linked *unstructured.Unstructured
	err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current, err := s.registrations.Get(ctx, expected.ClusterID, metav1.GetOptions{})
		if err != nil {
			return err
		}
		registration, err := decodeRegistration(current)
		if err != nil {
			return err
		}
		if !sameStableAgentIdentity(registration, expected) || (expected.IdentityRevision > 0 && registration.IdentityRevision != expected.IdentityRevision) || (expected.IdentityRevision == 0 && registration.IdentityRevision > 1) {
			return ErrStaleAgentIdentity
		}
		if registration.LifecycleGeneration != expected.LifecycleGeneration || !allowsAgentCredentials(registration.Phase) {
			return ErrStaleAgentLifecycle
		}
		if registration.AgentCredentialSecretName != "" && registration.AgentCredentialSecretName != secretName {
			return fmt.Errorf("%w: registration points at another agent credential", ErrRegistryInvariant)
		}
		if registration.IdentityRevision > 0 && registration.AgentCredentialSecretName == secretName {
			linked = current
			return nil
		}
		typed, err := registrationResourceFromUnstructured(current)
		if err != nil {
			return err
		}
		if typed.Spec.IdentityRevision <= 0 {
			typed.Spec.IdentityRevision = 1
		}
		typed.Spec.AgentCredentialRef = &registrationLocalObjectRef{Name: secretName}
		object, err := runtime.DefaultUnstructuredConverter.ToUnstructured(typed)
		if err != nil {
			return err
		}
		linked, err = s.registrations.Update(ctx, &unstructured.Unstructured{Object: object}, metav1.UpdateOptions{})
		return err
	})
	if err != nil {
		return Registration{}, fmt.Errorf("link agent credential: %w", err)
	}
	registration, err := decodeRegistration(linked)
	if err != nil {
		return Registration{}, err
	}
	return registration, nil
}

func (s *KubernetesStore) bindCurrentCertificateRecord(ctx context.Context, expected Registration, candidate AgentCertificateRecord, secretName string, maxCertificates int) (AgentCertificateRecord, error) {
	var selected AgentCertificateRecord
	err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		resource, err := s.registrations.Get(ctx, expected.ClusterID, metav1.GetOptions{})
		if err != nil {
			return err
		}
		current, err := decodeRegistration(resource)
		if err != nil {
			return err
		}
		if err := validateAgentTrustEpoch(current, expected); err != nil {
			return err
		}
		if current.AgentCredentialSecretName != secretName {
			return ErrStaleAgentIdentity
		}
		secret, err := s.secrets.Get(ctx, secretName, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			data, marshalErr := encodeAgentCredentialData(expected.IdentityRevision, expected.LifecycleGeneration, []AgentCertificateRecord{candidate})
			if marshalErr != nil {
				return marshalErr
			}
			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name: secretName, Namespace: s.namespace,
					Labels:          map[string]string{managedByLabel: managedByValue},
					OwnerReferences: []metav1.OwnerReference{registrationOwnerReference(resource)},
				},
				Type: corev1.SecretTypeOpaque,
				Data: data,
			}
			if _, err = s.secrets.Create(ctx, secret, metav1.CreateOptions{}); apierrors.IsAlreadyExists(err) {
				return apierrors.NewConflict(corev1.Resource("secrets"), secretName, err)
			}
			if err == nil {
				selected = candidate
			}
			return err
		}
		if err != nil {
			return err
		}
		revision, generation, records, migrated, err := decodeAgentCredentialDataForEpoch(secret)
		if err != nil {
			return err
		}
		if revision != expected.IdentityRevision {
			return ErrStaleAgentIdentity
		}
		if generation != expected.LifecycleGeneration {
			return ErrStaleAgentLifecycle
		}
		active := records[:0]
		var sameKey *AgentCertificateRecord
		for _, record := range records {
			if !record.ExpiresAt.After(s.now()) {
				continue
			}
			active = append(active, record)
			if record.PublicKeyHash == candidate.PublicKeyHash {
				copy := record
				sameKey = &copy
			}
		}
		if sameKey != nil {
			selected = *sameKey
			if !migrated {
				return nil
			}
			data, encodeErr := encodeAgentCredentialData(revision, generation, active)
			if encodeErr != nil {
				return encodeErr
			}
			updated := secret.DeepCopy()
			updated.Data = data
			_, updateErr := s.secrets.Update(ctx, updated, metav1.UpdateOptions{})
			return updateErr
		}
		if len(active) >= maxCertificates {
			if migrated {
				data, encodeErr := encodeAgentCredentialData(revision, generation, active)
				if encodeErr != nil {
					return encodeErr
				}
				updated := secret.DeepCopy()
				updated.Data = data
				if _, updateErr := s.secrets.Update(ctx, updated, metav1.UpdateOptions{}); updateErr != nil {
					return updateErr
				}
			}
			return ErrAgentCertificateLimit
		}
		active = append(active, candidate)
		sort.Slice(active, func(i, j int) bool { return active[i].PublicKeyHash < active[j].PublicKeyHash })
		data, err := encodeAgentCredentialData(revision, generation, active)
		if err != nil {
			return err
		}
		updated := secret.DeepCopy()
		updated.Data = data
		if s.beforeAgentCertificateUpdate != nil {
			if err := s.beforeAgentCertificateUpdate(); err != nil {
				return err
			}
		}
		if _, err := s.secrets.Update(ctx, updated, metav1.UpdateOptions{}); err != nil {
			return err
		}
		selected = candidate
		return nil
	})
	return selected, err
}

func encodeAgentCredentialData(revision, generation uint64, records []AgentCertificateRecord) (map[string][]byte, error) {
	encoded, err := json.Marshal(records)
	if err != nil {
		return nil, err
	}
	return map[string][]byte{
		agentCredentialSchemaKey:     []byte(agentCredentialSchema),
		agentCredentialRevisionKey:   []byte(strconv.FormatUint(revision, 10)),
		agentCredentialGenerationKey: []byte(strconv.FormatUint(generation, 10)),
		agentCertificatesKey:         encoded,
	}, nil
}

func decodeAgentCredentialData(secret *corev1.Secret) (uint64, uint64, []AgentCertificateRecord, error) {
	if secret == nil || string(secret.Data[agentCredentialSchemaKey]) != agentCredentialSchema {
		return 0, 0, nil, fmt.Errorf("%w: agent credential schema is missing or unsupported", ErrRegistryInvariant)
	}
	revision, err := strconv.ParseUint(string(secret.Data[agentCredentialRevisionKey]), 10, 64)
	if err != nil || revision == 0 {
		return 0, 0, nil, fmt.Errorf("%w: agent credential identity revision is invalid", ErrRegistryInvariant)
	}
	generation, err := strconv.ParseUint(string(secret.Data[agentCredentialGenerationKey]), 10, 64)
	if err != nil || generation == 0 {
		return 0, 0, nil, fmt.Errorf("%w: agent credential lifecycle generation is invalid", ErrRegistryInvariant)
	}
	var records []AgentCertificateRecord
	if err := json.Unmarshal(secret.Data[agentCertificatesKey], &records); err != nil {
		return 0, 0, nil, fmt.Errorf("%w: agent certificate records are invalid", ErrRegistryInvariant)
	}
	for _, record := range records {
		if record.IdentityRevision != revision || record.LifecycleGeneration != generation || record.PublicKeyHash == "" || record.SerialNumber == "" || len(record.CertificatePEM) == 0 || len(record.CABundlePEM) == 0 || record.ExpiresAt.IsZero() {
			return 0, 0, nil, fmt.Errorf("%w: agent certificate record is incomplete or belongs to another trust epoch", ErrRegistryInvariant)
		}
	}
	return revision, generation, records, nil
}

func decodeAgentCredentialDataForEpoch(secret *corev1.Secret) (uint64, uint64, []AgentCertificateRecord, bool, error) {
	if secret == nil {
		return 0, 0, nil, false, fmt.Errorf("%w: agent credential Secret is missing", ErrRegistryInvariant)
	}
	switch string(secret.Data[agentCredentialSchemaKey]) {
	case agentCredentialSchema:
		revision, generation, records, err := decodeAgentCredentialData(secret)
		return revision, generation, records, false, err
	case previousAgentCredentialSchema:
		revision, err := strconv.ParseUint(string(secret.Data[agentCredentialRevisionKey]), 10, 64)
		if err != nil || revision == 0 {
			return 0, 0, nil, false, fmt.Errorf("%w: previous agent credential identity revision is invalid", ErrRegistryInvariant)
		}
		var records []AgentCertificateRecord
		if err := json.Unmarshal(secret.Data[agentCertificatesKey], &records); err != nil {
			return 0, 0, nil, false, fmt.Errorf("%w: previous agent certificate records are invalid", ErrRegistryInvariant)
		}
		for index := range records {
			record := &records[index]
			if record.IdentityRevision != revision || record.LifecycleGeneration != 0 || !completeAgentCertificateRecord(*record) {
				return 0, 0, nil, false, fmt.Errorf("%w: previous agent certificate record is incomplete", ErrRegistryInvariant)
			}
			record.LifecycleGeneration = 1
		}
		return revision, 1, records, true, nil
	case legacyAgentCredentialSchema:
		var records []AgentCertificateRecord
		if err := json.Unmarshal(secret.Data[agentCertificatesKey], &records); err != nil {
			return 0, 0, nil, false, fmt.Errorf("%w: legacy agent certificate records are invalid", ErrRegistryInvariant)
		}
		for index := range records {
			record := &records[index]
			if record.IdentityRevision != 0 || record.LifecycleGeneration != 0 || !completeAgentCertificateRecord(*record) {
				return 0, 0, nil, false, fmt.Errorf("%w: legacy agent certificate record is incomplete", ErrRegistryInvariant)
			}
			record.IdentityRevision = 1
			record.LifecycleGeneration = 1
		}
		return 1, 1, records, true, nil
	default:
		return 0, 0, nil, false, fmt.Errorf("%w: agent credential schema is missing or unsupported", ErrRegistryInvariant)
	}
}

func completeAgentCertificateRecord(record AgentCertificateRecord) bool {
	return record.PublicKeyHash != "" && record.SerialNumber != "" && len(record.CertificatePEM) > 0 && len(record.CABundlePEM) > 0 && !record.ExpiresAt.IsZero()
}

func sameStableAgentIdentity(current, expected Registration) bool {
	return current.ClusterID == expected.ClusterID &&
		current.Identity.InstallationIDHash == expected.Identity.InstallationIDHash &&
		current.Identity.ClusterFingerprint == expected.Identity.ClusterFingerprint &&
		current.CredentialSecretName == expected.CredentialSecretName
}

func sameAgentIdentity(current, expected Registration) bool {
	return sameStableAgentIdentity(current, expected) && current.IdentityRevision == expected.IdentityRevision
}

func allowsAgentCredentials(phase RegistrationPhase) bool {
	return phase == RegistrationPhasePending || phase == RegistrationPhaseActive
}

func validateAgentTrustEpoch(current, expected Registration) error {
	if !sameAgentIdentity(current, expected) {
		return ErrStaleAgentIdentity
	}
	if current.LifecycleGeneration != expected.LifecycleGeneration || !allowsAgentCredentials(current.Phase) {
		return ErrStaleAgentLifecycle
	}
	return nil
}

func (s *KubernetesStore) reconcileRecoveryUpdate(ctx context.Context, original Registration, newHash, newClaimName string, expectedRevision, expectedLifecycleGeneration uint64) (*unstructured.Unstructured, bool, error) {
	reconcileCtx, cancel, err := s.newRecoveryReconcileContext(ctx)
	if err != nil {
		return nil, false, err
	}
	defer cancel()
	current, err := s.registrations.Get(reconcileCtx, original.ClusterID, metav1.GetOptions{})
	if err != nil {
		return nil, false, err
	}
	registration, err := decodeRegistration(current)
	if err != nil {
		return nil, false, err
	}
	journalGeneration, _ := strconv.ParseUint(current.GetAnnotations()[recoveryLifecycleGenerationKey], 10, 64)
	if registration.Identity.InstallationIDHash == newHash &&
		registration.CredentialSecretName == newClaimName &&
		registration.IdentityRevision == expectedRevision &&
		(journalGeneration == expectedLifecycleGeneration ||
			(registration.Phase == RegistrationPhasePending && registration.LifecycleGeneration == expectedLifecycleGeneration)) {
		return current, true, nil
	}
	if sameAgentIdentity(registration, original) {
		return current, false, nil
	}
	return nil, false, ErrIdentityConflict
}

func (s *KubernetesStore) finalizeRecovery(ctx context.Context, resource *unstructured.Unstructured, currentClaimName string) error {
	registration, err := decodeRegistration(resource)
	if err != nil {
		return err
	}
	if registration.IdentityRevision == 0 {
		return fmt.Errorf("%w: recovered identity revision is missing", ErrRegistryInvariant)
	}
	if err := s.ensureClaimOwner(ctx, currentClaimName, resource); err != nil {
		return fmt.Errorf("bind recovered installation claim: %w", err)
	}
	superseded := resource.GetAnnotations()[recoverySupersededClaimKey]
	supersededUID := resource.GetAnnotations()[recoverySupersededClaimUIDKey]
	expectedLifecycleGeneration, parseErr := strconv.ParseUint(resource.GetAnnotations()[recoveryLifecycleGenerationKey], 10, 64)
	if parseErr != nil {
		if superseded == "" {
			expectedLifecycleGeneration = registration.LifecycleGeneration
		} else {
			expectedLifecycleGeneration = registration.LifecycleGeneration + 1
		}
	}
	if expectedLifecycleGeneration == 0 {
		return fmt.Errorf("%w: recovered lifecycle generation is missing", ErrRegistryInvariant)
	}
	if err := s.ensureAgentCredentialEpoch(ctx, resource, registration.IdentityRevision, expectedLifecycleGeneration); err != nil {
		return fmt.Errorf("invalidate superseded agent credentials: %w", err)
	}
	if err := s.ensureRecoveryPendingStatus(ctx, registration, expectedLifecycleGeneration); err != nil {
		return err
	}
	registration, err = s.Get(ctx, registration.ClusterID)
	if err != nil {
		return err
	}
	if err := s.InvalidateAccessCredential(ctx, registration, "agent-recovery"); err != nil {
		return fmt.Errorf("invalidate recovered access credential: %w", err)
	}
	if superseded == "" {
		return nil
	}
	if err := s.validateRecoveryJournal(ctx, registration, superseded, supersededUID, expectedLifecycleGeneration); err != nil {
		return err
	}
	if superseded != currentClaimName {
		claim, getErr := s.secrets.Get(ctx, superseded, metav1.GetOptions{})
		if getErr == nil && supersededUID != "" {
			clusterID, _, _, _, identityErr := claimIdentity(claim)
			if identityErr != nil || clusterID != resource.GetName() || string(claim.UID) != supersededUID {
				return fmt.Errorf("%w: superseded installation claim does not belong to registration", ErrRegistryInvariant)
			}
			if s.beforeSupersededClaimDelete != nil {
				if hookErr := s.beforeSupersededClaimDelete(); hookErr != nil {
					return hookErr
				}
			}
			if err := s.validateRecoveryJournal(ctx, registration, superseded, supersededUID, expectedLifecycleGeneration); err != nil {
				return err
			}
			uid := claim.UID
			getErr = s.secrets.Delete(ctx, superseded, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}})
		}
		if getErr != nil && !apierrors.IsNotFound(getErr) {
			return fmt.Errorf("delete superseded installation claim: %w", getErr)
		}
	}
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current, getErr := s.registrations.Get(ctx, resource.GetName(), metav1.GetOptions{})
		if getErr != nil {
			return getErr
		}
		currentRegistration, decodeErr := decodeRegistration(current)
		if decodeErr != nil {
			return decodeErr
		}
		if !sameAgentIdentity(currentRegistration, registration) || currentRegistration.LifecycleGeneration != expectedLifecycleGeneration {
			return ErrStaleAgentIdentity
		}
		journal := current.GetAnnotations()[recoverySupersededClaimKey]
		journalUID := current.GetAnnotations()[recoverySupersededClaimUIDKey]
		if journal == "" {
			return nil
		}
		if journal != superseded || journalUID != supersededUID {
			return ErrStaleAgentIdentity
		}
		typed, convertErr := registrationResourceFromUnstructured(current)
		if convertErr != nil {
			return convertErr
		}
		annotations := typed.Annotations
		delete(annotations, recoverySupersededClaimKey)
		delete(annotations, recoverySupersededClaimUIDKey)
		delete(annotations, recoveryLifecycleGenerationKey)
		object, convertErr := runtime.DefaultUnstructuredConverter.ToUnstructured(typed)
		if convertErr != nil {
			return convertErr
		}
		_, getErr = s.registrations.Update(ctx, &unstructured.Unstructured{Object: object}, metav1.UpdateOptions{})
		return getErr
	})
}

func (s *KubernetesStore) validateRecoveryJournal(ctx context.Context, expected Registration, superseded, supersededUID string, lifecycleGeneration uint64) error {
	current, err := s.registrations.Get(ctx, expected.ClusterID, metav1.GetOptions{})
	if err != nil {
		return err
	}
	registration, err := decodeRegistration(current)
	if err != nil {
		return err
	}
	if !sameAgentIdentity(registration, expected) ||
		registration.LifecycleGeneration != lifecycleGeneration ||
		current.GetAnnotations()[recoverySupersededClaimKey] != superseded ||
		current.GetAnnotations()[recoverySupersededClaimUIDKey] != supersededUID {
		return ErrStaleAgentIdentity
	}
	return nil
}

func (s *KubernetesStore) ensureAgentCredentialEpoch(ctx context.Context, resource *unstructured.Unstructured, revision, generation uint64) error {
	secretName := agentCredentialSecretPrefix + resource.GetName()
	wantOwner := registrationOwnerReference(resource)
	emptyData, err := encodeAgentCredentialData(revision, generation, []AgentCertificateRecord{})
	if err != nil {
		return err
	}
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		secret, getErr := s.secrets.Get(ctx, secretName, metav1.GetOptions{})
		if apierrors.IsNotFound(getErr) {
			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name: secretName, Namespace: s.namespace,
					Labels:          map[string]string{managedByLabel: managedByValue},
					OwnerReferences: []metav1.OwnerReference{wantOwner},
				},
				Type: corev1.SecretTypeOpaque,
				Data: emptyData,
			}
			_, createErr := s.secrets.Create(ctx, secret, metav1.CreateOptions{})
			if apierrors.IsAlreadyExists(createErr) {
				return apierrors.NewConflict(corev1.Resource("secrets"), secretName, createErr)
			}
			return createErr
		}
		if getErr != nil {
			return getErr
		}
		persistedRevision, persistedGeneration, _, migrated, getErr := decodeAgentCredentialDataForEpoch(secret)
		if getErr != nil {
			return getErr
		}
		if persistedRevision > revision {
			return ErrStaleAgentIdentity
		}
		if persistedGeneration > generation {
			return ErrStaleAgentLifecycle
		}
		ownerCurrent := len(secret.OwnerReferences) == 1 && secret.OwnerReferences[0].UID == wantOwner.UID && secret.OwnerReferences[0].Name == wantOwner.Name
		if !migrated && persistedRevision == revision && persistedGeneration == generation && ownerCurrent {
			return nil
		}
		updated := secret.DeepCopy()
		updated.OwnerReferences = []metav1.OwnerReference{wantOwner}
		if migrated || persistedRevision != revision || persistedGeneration != generation {
			updated.Data = emptyData
		}
		_, updateErr := s.secrets.Update(ctx, updated, metav1.UpdateOptions{})
		return updateErr
	})
}

func (s *KubernetesStore) validateAgentCredentialSchemaForRecovery(ctx context.Context, registration Registration) error {
	secret, err := s.secrets.Get(ctx, agentCredentialSecretPrefix+registration.ClusterID, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	_, _, _, _, err = decodeAgentCredentialDataForEpoch(secret)
	return err
}

func (s *KubernetesStore) ensureRecoveryPendingStatus(ctx context.Context, expected Registration, expectedGeneration uint64) error {
	if expectedGeneration == 0 {
		return ErrStaleAgentLifecycle
	}
	var updated *unstructured.Unstructured
	err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current, getErr := s.registrations.Get(ctx, expected.ClusterID, metav1.GetOptions{})
		if getErr != nil {
			return getErr
		}
		registration, decodeErr := decodeRegistration(current)
		if decodeErr != nil {
			return decodeErr
		}
		if !sameAgentIdentity(registration, expected) {
			return ErrStaleAgentIdentity
		}
		typed, decodeErr := registrationResourceFromUnstructured(current)
		if decodeErr != nil {
			return decodeErr
		}
		if registration.Phase == RegistrationPhasePending &&
			registration.LifecycleGeneration == expectedGeneration &&
			typed.Status.ObservedGeneration == typed.Generation {
			updated = current
			return nil
		}
		if registration.LifecycleGeneration+1 != expectedGeneration {
			return ErrStaleAgentLifecycle
		}
		typed.Status.Phase = string(RegistrationPhasePending)
		typed.Status.ObservedGeneration = typed.Generation
		typed.Status.LifecycleGeneration = int64(expectedGeneration)
		if s.beforeRecoveryStatusUpdate != nil {
			if hookErr := s.beforeRecoveryStatusUpdate(); hookErr != nil {
				return hookErr
			}
		}
		object, convertErr := runtime.DefaultUnstructuredConverter.ToUnstructured(typed)
		if convertErr != nil {
			return convertErr
		}
		updated, getErr = s.registrations.UpdateStatus(ctx, &unstructured.Unstructured{Object: object}, metav1.UpdateOptions{})
		return getErr
	})
	if err == nil {
		return nil
	}
	reconcileCtx, cancel, reconcileErr := s.newRecoveryReconcileContext(ctx)
	if reconcileErr != nil {
		return fmt.Errorf("set recovered registration Pending: %w", err)
	}
	defer cancel()
	updated, reconcileErr = s.registrations.Get(reconcileCtx, expected.ClusterID, metav1.GetOptions{})
	if reconcileErr != nil {
		return fmt.Errorf("set recovered registration Pending: update failed (%v), reconciliation failed: %w", err, reconcileErr)
	}
	registration, reconcileErr := decodeRegistration(updated)
	if reconcileErr != nil || !sameAgentIdentity(registration, expected) {
		return fmt.Errorf("set recovered registration Pending: %w", ErrStaleAgentIdentity)
	}
	typed, reconcileErr := registrationResourceFromUnstructured(updated)
	if reconcileErr == nil &&
		registration.LifecycleGeneration == expectedGeneration &&
		typed.Status.Phase == string(RegistrationPhasePending) &&
		typed.Status.ObservedGeneration == typed.Generation {
		return nil
	}
	return fmt.Errorf("set recovered registration Pending: %w", err)
}

func (s *KubernetesStore) newRecoveryReconcileContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if s.recoveryReconcileTimeout <= 0 {
		return nil, nil, fmt.Errorf("%w: recovery reconcile timeout is not configured", ErrRegistryInvariant)
	}
	reconcileCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.recoveryReconcileTimeout)
	return reconcileCtx, cancel, nil
}
