// kubernetes_enrollment_requests.go takes enrollment tokens made outside the
// hub: automation puts a token of its own into a labeled
// Secret in the registry namespace, the gateway records the token as any other
// (digest, expiry, installation limit) and deletes the Secret.
//
// Every gateway replica watches the requests; none leads. A token's record is
// named after its digest, so the second replica to take a request finds the
// record instead of making another, and a replica that stopped between the
// record and the deletion leaves work any other finishes.
//
// The chart's ValidatingAdmissionPolicy (agents-enrollment-requests.yaml)
// refuses a malformed request when it is created, so its author sees why. The
// checks here are the same and stand on their own: the policy may be missing
// or older. The token itself never reaches a log line or an error.
package registry

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

const (
	enrollmentRequestLabel  = "agents.vortilis.com/enrollment-request"
	enrollmentRequestPrefix = "enroll-"
	requestTTLAnnotation    = "agents.vortilis.com/ttl"
	requestLimitAnnotation  = "agents.vortilis.com/installations"
	requestTokenKey         = "token"

	// The length of a token made outside the hub. The hub cannot tell a random
	// token from a guessable one, only a short one; the longest is what an
	// agent sends (remoteagent readEnrollmentToken).
	minRequestTokenLength = 32
	maxRequestTokenLength = 256

	defaultRequestTTL           = time.Hour
	minRequestTTL               = time.Minute
	defaultRequestInstallations = 1

	enrollmentRequestPageSize     = 100
	maxEnrollmentRequestRetryWait = 30 * time.Second
)

var (
	// The forms the admission policy accepts too.
	requestTTLPattern   = regexp.MustCompile(`^[1-9][0-9]{0,5}[smh]$`)
	requestLimitPattern = regexp.MustCompile(`^[1-9][0-9]{0,3}$`)
)

// EnrollmentRequestLimits are the hub's limits a request must stay within.
type EnrollmentRequestLimits struct {
	MaxTTL           time.Duration
	MaxInstallations int
}

// enrollmentRequest is one checked request.
type enrollmentRequest struct {
	token         string
	expiresAt     time.Time
	installations int
}

// refusedRequestError says why a request is not accepted; it never quotes the
// token.
type refusedRequestError struct{ reason string }

func (e *refusedRequestError) Error() string { return e.reason }

func refuseRequest(format string, args ...any) error {
	return &refusedRequestError{reason: fmt.Sprintf(format, args...)}
}

// EnrollmentRequestReceiver accepts the enrollment requests of one registry
// namespace.
type EnrollmentRequestReceiver struct {
	store      *KubernetesStore
	limits     EnrollmentRequestLimits
	retryDelay time.Duration
	logger     *logpkg.Logger
}

// NewEnrollmentRequestReceiver builds the receiver; Run starts it.
func NewEnrollmentRequestReceiver(store *KubernetesStore, limits EnrollmentRequestLimits, retryDelay time.Duration, logger *logpkg.Logger) (*EnrollmentRequestReceiver, error) {
	if store == nil || logger == nil {
		return nil, fmt.Errorf("enrollment requests need a registry store and a logger")
	}
	if limits.MaxTTL <= 0 || limits.MaxInstallations <= 0 || retryDelay <= 0 {
		return nil, fmt.Errorf("enrollment request limits and retry delay must be positive")
	}
	return &EnrollmentRequestReceiver{store: store, limits: limits, retryDelay: retryDelay, logger: logger}, nil
}

// Run accepts the requests already there, then every new one, until ctx ends.
// Whatever fails — a list, the watch, one request — is tried again from a new
// list after a pause that grows while failures go on. A failure is logged when
// it starts, not at every attempt.
func (r *EnrollmentRequestReceiver) Run(ctx context.Context) error {
	delay := r.retryDelay
	logged := ""
	for {
		err := r.receive(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			delay, logged = r.retryDelay, ""
		} else if text := err.Error(); text != logged {
			r.logger.TypedWithFields(logpkg.LogTypeSystem, map[string]any{"error": text}).Warn("Enrollment requests could not be read or accepted; retrying")
			logged = text
		}
		if waitErr := waitAgentSessionRetry(ctx, delay); waitErr != nil {
			return waitErr
		}
		if err != nil {
			delay = min(delay*2, max(maxEnrollmentRequestRetryWait, r.retryDelay))
		}
	}
}

// receive takes the present requests and watches for new ones. It returns nil
// when the API server ended the watch, which it does every so often.
func (r *EnrollmentRequestReceiver) receive(ctx context.Context) error {
	resourceVersion, err := r.receivePresent(ctx)
	if err != nil {
		return err
	}
	watcher, err := r.store.secrets.Watch(ctx, metav1.ListOptions{
		LabelSelector: enrollmentRequestLabel + "=true", ResourceVersion: resourceVersion,
	})
	if err != nil {
		return fmt.Errorf("watch enrollment requests: %w", err)
	}
	defer watcher.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case event, open := <-watcher.ResultChan():
			if !open {
				return nil
			}
			switch event.Type {
			case watch.Added, watch.Modified:
				secret, ok := event.Object.(*corev1.Secret)
				if !ok {
					return fmt.Errorf("watch enrollment requests: unexpected object %T", event.Object)
				}
				if err := r.take(ctx, secret.Name); err != nil {
					return err
				}
			case watch.Error:
				return fmt.Errorf("watch enrollment requests: %w", apierrors.FromObject(event.Object))
			}
		}
	}
}

// receivePresent takes every request of a fresh list and returns the list's
// revision. One failing request does not hold back the others.
func (r *EnrollmentRequestReceiver) receivePresent(ctx context.Context) (string, error) {
	var firstErr error
	var continueToken string
	for {
		list, err := r.store.secrets.List(ctx, metav1.ListOptions{
			LabelSelector: enrollmentRequestLabel + "=true", Limit: enrollmentRequestPageSize, Continue: continueToken,
		})
		if err != nil {
			return "", fmt.Errorf("list enrollment requests: %w", err)
		}
		for index := range list.Items {
			if err := r.take(ctx, list.Items[index].Name); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if continueToken = list.Continue; continueToken == "" {
			return list.ResourceVersion, firstErr
		}
	}
}

// take handles one request. It reads the Secret again first: another replica
// has usually finished it by now, and an event that waited here must not bring
// back a token revoked since. One gap stays: a token revoked while the deletion
// of its request keeps failing is recorded again by the retry, for what is left
// of its time. The request is still there, and it asks for exactly that.
func (r *EnrollmentRequestReceiver) take(ctx context.Context, name string) error {
	// Never touch a Secret that is not a request by name: the namespace holds
	// every agent's credentials, and a label is easy to put on the wrong one.
	if !strings.HasPrefix(name, enrollmentRequestPrefix) {
		return nil
	}
	secret, err := r.store.secrets.Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read enrollment request %s: %w", name, err)
	}
	if secret.DeletionTimestamp != nil || secret.Labels[enrollmentRequestLabel] != "true" {
		return nil
	}
	request, err := parseEnrollmentRequest(secret, r.limits, r.store.now())
	var refused *refusedRequestError
	if errors.As(err, &refused) {
		return r.refuse(ctx, secret, refused.reason)
	}
	if err != nil {
		return err
	}
	tokenID, outcome, err := r.store.recordRequestedToken(ctx, request, enrollmentRequestCreator(name))
	if err != nil {
		return fmt.Errorf("record the token of enrollment request %s: %w", name, err)
	}
	switch outcome {
	case requestedTokenCreated:
		r.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
			"request": name, "token_id": tokenID,
			"expires_at": request.expiresAt.Format(time.RFC3339), "max_installations": request.installations,
		}).Info("Enrollment request accepted")
	case requestedTokenOfAnotherRequest:
		r.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{"request": name, "token_id": tokenID}).
			Warn("Enrollment request repeats a token the hub already has: the token's own expiry and limit stay; make a new token for every request")
	}
	_, err = r.remove(ctx, secret)
	return err
}

// refuse deletes a request that cannot be accepted. Only the replica that
// deleted it logs the reason.
func (r *EnrollmentRequestReceiver) refuse(ctx context.Context, secret *corev1.Secret, reason string) error {
	removed, err := r.remove(ctx, secret)
	if removed {
		r.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{"request": secret.Name, "reason": reason}).
			Warn("Enrollment request refused and deleted")
	}
	return err
}

func (r *EnrollmentRequestReceiver) remove(ctx context.Context, secret *corev1.Secret) (bool, error) {
	err := r.store.secrets.Delete(ctx, secret.Name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &secret.UID}})
	if apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
		// Gone, or a new request under the same name: that one has its own event.
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("delete enrollment request %s: %w", secret.Name, err)
	}
	return true, nil
}

// parseEnrollmentRequest checks a request against the hub's limits. The token
// expires ttl after the request was created, however late the hub reads it.
func parseEnrollmentRequest(secret *corev1.Secret, limits EnrollmentRequestLimits, now time.Time) (enrollmentRequest, error) {
	if secret.Type != "" && secret.Type != corev1.SecretTypeOpaque {
		return enrollmentRequest{}, refuseRequest("the Secret's type must be Opaque")
	}
	// Either would outlive the request: a finalizer keeps the Secret with the
	// token in it, and as a labeled token record it would fail every cleanup.
	if _, record := secret.Labels[enrollmentTokenLabel]; record || len(secret.Finalizers) > 0 {
		return enrollmentRequest{}, refuseRequest("the Secret must have no finalizers and no label %s", enrollmentTokenLabel)
	}
	raw, found := secret.Data[requestTokenKey]
	if !found || len(secret.Data) != 1 {
		return enrollmentRequest{}, refuseRequest("the Secret must hold the key %q and no other", requestTokenKey)
	}
	token := strings.TrimSpace(string(raw))
	if !validRequestToken(token) {
		return enrollmentRequest{}, refuseRequest("the token must be %d to %d characters of text and must not start with %q",
			minRequestTokenLength, maxRequestTokenLength, enrollmentTokenVersionPrefix)
	}
	ttl := min(defaultRequestTTL, limits.MaxTTL)
	if value, set := secret.Annotations[requestTTLAnnotation]; set {
		parsed, err := time.ParseDuration(value)
		if err != nil || !requestTTLPattern.MatchString(value) || parsed < minRequestTTL || parsed > limits.MaxTTL {
			return enrollmentRequest{}, refuseRequest("annotation %s must be one number with s, m or h, from %s to %s", requestTTLAnnotation, minRequestTTL, limits.MaxTTL)
		}
		ttl = parsed
	}
	installations := defaultRequestInstallations
	if value, set := secret.Annotations[requestLimitAnnotation]; set {
		parsed, err := strconv.Atoi(value)
		if err != nil || !requestLimitPattern.MatchString(value) || parsed > limits.MaxInstallations {
			return enrollmentRequest{}, refuseRequest("annotation %s must be a number from 1 to %d", requestLimitAnnotation, limits.MaxInstallations)
		}
		installations = parsed
	}
	expiresAt := secret.CreationTimestamp.UTC().Add(ttl)
	if !now.Before(expiresAt) {
		return enrollmentRequest{}, refuseRequest("it expired at %s, before the hub read it", expiresAt.Format(time.RFC3339))
	}
	return enrollmentRequest{token: token, expiresAt: expiresAt, installations: installations}, nil
}

// validRequestToken reports whether token is of the form made outside the hub.
// The hub's own version prefix is left out, so the two forms never overlap. It
// refuses no more than it must: the admission policy sees only the length and
// the prefix, so any other refusal would reach the hub's log and not the
// request's author. Text, because an agent cannot send anything else.
func validRequestToken(token string) bool {
	return len(token) >= minRequestTokenLength && len(token) <= maxRequestTokenLength &&
		!strings.HasPrefix(token, enrollmentTokenVersionPrefix) && utf8.ValidString(token)
}

// requestedTokenID names the record of a token made outside the hub: half of
// its digest in the form of the hub's own token IDs, so listing and revoking
// work as for any other.
func requestedTokenID(digest [sha256.Size]byte) string {
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(digest[:16]))
}

func enrollmentRequestCreator(name string) string { return "enrollment request " + name }

type requestedTokenOutcome int

const (
	requestedTokenCreated requestedTokenOutcome = iota
	// requestedTokenKnown: this request's token is recorded already, by another
	// replica or before a restart.
	requestedTokenKnown
	requestedTokenOfAnotherRequest
)

// recordRequestedToken persists the token as CreateEnrollmentToken does.
func (s *KubernetesStore) recordRequestedToken(ctx context.Context, request enrollmentRequest, creator string) (string, requestedTokenOutcome, error) {
	digest := sha256.Sum256([]byte(request.token))
	id := requestedTokenID(digest)
	secret := s.enrollmentTokenSecret(EnrollmentTokenRequest{
		Kind: EnrollmentTokenKindStandard, MaxInstallations: request.installations, CreatedBy: creator,
	}, "", id, digest, request.expiresAt)
	_, err := s.secrets.Create(ctx, secret, metav1.CreateOptions{})
	if err == nil {
		return id, requestedTokenCreated, nil
	}
	if !apierrors.IsAlreadyExists(err) {
		return "", 0, err
	}
	existing, err := s.secrets.Get(ctx, secret.Name, metav1.GetOptions{})
	if err != nil {
		// Not found: revoked or cleaned up this moment; the retry decides anew.
		return "", 0, err
	}
	if subtle.ConstantTimeCompare(existing.Data[tokenHashKey], []byte(hex.EncodeToString(digest[:]))) != 1 {
		return "", 0, fmt.Errorf("%w: token record %s belongs to another token", ErrRegistryInvariant, secret.Name)
	}
	if string(existing.Data[tokenCreatedByKey]) != creator {
		return id, requestedTokenOfAnotherRequest, nil
	}
	return id, requestedTokenKnown, nil
}
