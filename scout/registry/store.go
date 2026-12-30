// store.go declares the durable registry contract and identity validation.
package registry

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
)

var (
	// ErrInvalidRegistrationInput means caller-supplied identity metadata failed
	// the bounded registry contract before any Kubernetes write was attempted.
	ErrInvalidRegistrationInput = errors.New("invalid remote cluster registration input")
	// ErrIdentityConflict means an installation identity was observed with a
	// different cluster fingerprint. It is quarantined rather than merged.
	ErrIdentityConflict = errors.New("remote cluster installation identity conflict")
	// ErrRegistryInvariant means persisted CRD and Secret state disagree.
	ErrRegistryInvariant = errors.New("remote cluster registry invariant violated")
)

// Store is the durable membership source of truth. Resource versions are opaque.
type Store interface {
	Check(context.Context) error
	Resolve(context.Context, ResolveRequest) (Registration, bool, error)
	Get(context.Context, string) (Registration, error)
	List(context.Context, ListOptions) (Snapshot, error)
	Watch(context.Context, string) (watch.Interface, error)
	Decode(runtime.Object) (Registration, error)
}

// ValidateResolveRequest validates identity input before any durable
// authorization accounting or registration mutation occurs.
func ValidateResolveRequest(request ResolveRequest) (ResolveRequest, error) {
	if err := ValidateInstallationIdentity(request.InstallationID, request.ClusterFingerprint); err != nil {
		return ResolveRequest{}, err
	}
	if err := ValidateDisplayName(request.DisplayName); err != nil {
		return ResolveRequest{}, err
	}
	return request, nil
}

// ValidateDisplayName bounds a cluster name — the agent's, at enrollment and on
// a later Control stream, or an admin's override: 1 to 253 characters of valid
// UTF-8, no surrounding whitespace, and nothing a reader cannot see (control and
// format characters, line separators): "prod" with a zero-width space inside
// would pass for the cluster prod. The agent's own configuration and the install
// dialog refuse the same.
func ValidateDisplayName(name string) error {
	if !utf8.ValidString(name) {
		return fmt.Errorf("%w: display_name must contain valid UTF-8", ErrInvalidRegistrationInput)
	}
	if length := utf8.RuneCountInString(name); length < 1 || length > 253 {
		return fmt.Errorf("%w: display_name must contain between 1 and 253 characters", ErrInvalidRegistrationInput)
	}
	if strings.TrimSpace(name) != name {
		return fmt.Errorf("%w: display_name must not start or end with whitespace", ErrInvalidRegistrationInput)
	}
	if strings.ContainsFunc(name, func(r rune) bool { return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) }) {
		return fmt.Errorf("%w: display_name must not contain invisible characters or line separators", ErrInvalidRegistrationInput)
	}
	return nil
}

// ValidateInstallationIdentity bounds the spoke identity strings every agent
// request that names an installation carries.
func ValidateInstallationIdentity(installationID, clusterFingerprint string) error {
	if !utf8.ValidString(installationID) || !utf8.ValidString(clusterFingerprint) {
		return fmt.Errorf("%w: registration strings must contain valid UTF-8", ErrInvalidRegistrationInput)
	}
	if length := utf8.RuneCountInString(installationID); length < 16 || length > 4096 {
		return fmt.Errorf("%w: installation_id must contain between 16 and 4096 characters", ErrInvalidRegistrationInput)
	}
	if length := utf8.RuneCountInString(clusterFingerprint); length < 8 || length > 512 {
		return fmt.Errorf("%w: cluster_fingerprint must contain between 8 and 512 characters", ErrInvalidRegistrationInput)
	}
	return nil
}

func validateResolveRequest(request ResolveRequest) (ResolveRequest, error) {
	return ValidateResolveRequest(request)
}

func installationHash(installationID string) string {
	sum := sha256.Sum256([]byte(installationID))
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:]))
}
