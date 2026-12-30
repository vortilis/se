// writer.go runs the duties that must have exactly one owner per agent
// installation: bootstrap, certificate renewal (also after expiry), identity
// recovery and access credential publication. The replica holding the writer
// Lease runs them; every replica, the writer included, serves its own control
// stream and tunnel from the identity the writer persists (runtime.go). One
// writer keeps the identity Secret free of racing overwrites and the hub at one
// access-credential rotation per period regardless of the replica count. A
// writer that keeps failing its duties steps down (election.go) so that a
// replica able to reach the gateway, or the new pod of a corrective rollout,
// can take over.
package remoteagent

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// errIdentityPending means no complete identity is persisted yet. A replica
// that is not the writer waits for it instead of enrolling on its own.
var errIdentityPending = errors.New("remote-agent identity is not persisted yet")

// errSteppedDown ends a tenure whose duties failed for longer than the
// step-down bound; the election loop releases the Lease.
var errSteppedDown = errors.New("remote-agent credential writer stepped down")

// credentialWriter holds the writer duties behind injectable operations so the
// tenure logic is testable without a gateway. Every operation that changes the
// identity also persists it before returning.
type credentialWriter struct {
	loadOrCreate func(context.Context) (identity, error)
	load         func(context.Context) (identity, error)
	bootstrap    func(context.Context, identity) (identity, error)
	// renewExpired renews an identity whose certificate expired by proving its
	// key; nil means such an identity bootstraps with the token.
	renewExpired func(context.Context, identity) (identity, error)
	// events reports expiry, renewal after expiry and refusals (events.go);
	// nil reports nothing.
	events          *identityEvents
	renew           func(context.Context, identity) (identity, error)
	publish         func(context.Context, identity) (accessCredential, uint64, error)
	renewalDeadline func(identity) time.Time
	// identityWritten wakes this replica's serve loop after a persisted change;
	// other replicas notice at their own renewal deadline or on a serve error.
	identityWritten func()
	// recovery carries "serve saw a rejected identity" from this replica.
	recovery <-chan struct{}
	// stepDown, when set, asks the election loop to release the Lease; nil
	// means this process is the only possible writer (no election).
	stepDown           func()
	stepDownAfter      time.Duration
	tokenRefreshBefore time.Duration
	retryInitialDelay  time.Duration
	retryMaxDelay      time.Duration
	now                func() time.Time
	logger             *logpkg.Logger

	// failingSince is the start of the current run of failed duties; zero
	// while healthy. Only the run goroutine touches it.
	failingSince time.Time
	// notNewerDelay is the wait before the next publish while the hub keeps a
	// current credential that outlives the one this writer can issue (a
	// lowered token TTL); zero otherwise. Only the run goroutine touches it.
	notNewerDelay time.Duration
}

// run owns the writer duties for one Lease tenure; ctx ends with the tenure.
func (w *credentialWriter) run(ctx context.Context) {
	// A request queued while another replica held the Lease is stale.
	select {
	case <-w.recovery:
	default:
	}
	w.failingSince = time.Time{}
	w.notNewerDelay = 0
	delay := w.retryInitialDelay
	for ctx.Err() == nil {
		err := w.serveTenure(ctx)
		if ctx.Err() != nil || errors.Is(err, errSteppedDown) {
			return
		}
		if errors.Is(err, errIdentityRotated) {
			delay = w.retryInitialDelay
			continue
		}
		// Duties succeeded since the previous failure: start backoff afresh.
		if w.failingSince.IsZero() {
			delay = w.retryInitialDelay
		}
		if w.failed(err) {
			return
		}
		w.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
			"grpc_status": grpcStatus(err),
			"reason":      grpcReason(err),
			"retry_in":    delay.String(),
		}).Warn("Remote-agent credential writer failed")
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		delay = nextRetryDelay(delay, w.retryMaxDelay)
	}
}

// succeeded marks the duties healthy again.
func (w *credentialWriter) succeeded() {
	w.failingSince = time.Time{}
}

// failed records a failed duty and reports whether the writer has now been
// failing long enough to step down. It signals the election loop itself.
func (w *credentialWriter) failed(err error) bool {
	now := w.now()
	if w.failingSince.IsZero() {
		w.failingSince = now
	}
	if w.stepDown == nil || now.Sub(w.failingSince) < w.stepDownAfter {
		return false
	}
	w.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
		"grpc_status":     grpcStatus(err),
		"reason":          grpcReason(err),
		"failing_for":     now.Sub(w.failingSince).String(),
		"step_down_after": w.stepDownAfter.String(),
	}).Warn("Remote-agent credential writer is stepping down after failing its duties")
	w.stepDown()
	return true
}

// serveTenure publishes at once, because the previous writer may have died
// just before its refresh, then keeps the credential and certificate current.
// errIdentityRotated asks run to start over with the persisted identity.
func (w *credentialWriter) serveTenure(ctx context.Context) error {
	current, err := w.loadOrCreate(ctx)
	if err != nil {
		return err
	}
	if !current.hasCertificate(w.now()) {
		if current, err = w.enroll(ctx, current); err != nil {
			return w.adoptOnConflict(err)
		}
		w.succeeded()
		w.identityWritten()
	}
	tokenDelay, err := w.publishCredential(ctx, current)
	if err != nil {
		return err
	}
	tokenTimer := time.NewTimer(tokenDelay)
	defer tokenTimer.Stop()
	certificateTimer := time.NewTimer(nextDelay(w.now(), w.renewalDeadline(current)))
	defer certificateTimer.Stop()
	renewRetry := w.retryInitialDelay
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-w.recovery:
			// A publish decides: success means the rejection is already gone
			// (for example, another writer recovered and this one adopted it).
			if tokenDelay, err = w.publishCredential(ctx, current); err != nil {
				return err
			}
			tokenTimer.Reset(tokenDelay)
		case <-certificateTimer.C:
			if !current.hasCertificate(w.now()) {
				// The certificate expired while its renewal kept failing (the
				// hub was unreachable): an ordinary renewal can no longer
				// authenticate. Start over at once; the next tenure renews it
				// after expiry by its key (enroll). Not a failure of its own.
				return errIdentityRotated
			}
			renewed, err := w.renew(ctx, current)
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				if identityRecoveryRequired(err) || errors.Is(err, errPersistedIdentityChanged) {
					return w.adoptOnConflict(w.recoverAfter(ctx, current, err))
				}
				// Retry the renewal alone: the published credential is
				// still current, so leaving the tenure would republish it.
				// A renewal-only failure does not count toward stepping
				// down: publication still works, so the hub is the problem
				// and another replica would fail the same way.
				w.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
					"grpc_status": grpcStatus(err),
					"reason":      grpcReason(err),
					"retry_in":    renewRetry.String(),
				}).Warn("Remote-agent certificate renewal failed")
				certificateTimer.Reset(renewRetry)
				renewRetry = nextRetryDelay(renewRetry, w.retryMaxDelay)
				continue
			}
			w.succeeded()
			renewRetry = w.retryInitialDelay
			current = renewed
			w.identityWritten()
			certificateTimer.Reset(nextDelay(w.now(), w.renewalDeadline(current)))
		case <-tokenTimer.C:
			if tokenDelay, err = w.publishCredential(ctx, current); err != nil {
				return err
			}
			tokenTimer.Reset(tokenDelay)
		}
	}
}

// enroll gets a certificate for an identity that has none. An expired one is
// renewed by proving its key. Only when the gateway does not know
// that call (an older hub) or refuses it does the writer fall back to the
// enrollment token — after a refusal, that is how an administrator's recovery
// token takes effect. A transport failure is retried as it is: the token
// would fail the same way.
func (w *credentialWriter) enroll(ctx context.Context, current identity) (identity, error) {
	if w.renewExpired == nil || !current.expiredRenewable(w.now()) {
		return w.bootstrap(ctx, current)
	}
	w.events.certificateExpired(ctx, current)
	renewed, err := w.renewExpired(ctx, current)
	if err == nil {
		w.events.renewedAfterExpiry(ctx, current)
		return renewed, nil
	}
	if ctx.Err() != nil || errors.Is(err, errPersistedIdentityChanged) {
		return identity{}, err
	}
	switch status.Code(err) {
	case codes.Unimplemented:
		// A hub without the renewal after expiry: the token is the only way.
	case codes.Unauthenticated, codes.FailedPrecondition, codes.NotFound, codes.InvalidArgument:
		w.events.recoveryRequired(ctx, err)
	default:
		return identity{}, err
	}
	return w.bootstrap(ctx, current)
}

func (w *credentialWriter) tokenRefreshDelay(credential accessCredential) time.Duration {
	return nextDelay(w.now(), credential.ExpiresAt.Add(-w.tokenRefreshBefore))
}

// notNewerMaxDelay bounds the wait between publishes the hub refuses as not
// newer. The hub accepts one once the new credential outlives the current, and
// the current then serves for a whole token TTL more — at least 10 minutes,
// the TokenRequest minimum — so a publish up to this late changes nothing for
// the cluster, while a short pause would cost the hub a handshake and a
// TokenRequest per agent every few seconds for the whole TTL difference.
const notNewerMaxDelay = 2 * time.Minute

// publishCredential publishes the access credential and returns the wait
// before the next publish: until the refresh point of the one published, or,
// while the hub keeps a current credential that outlives the one this writer
// can issue (a lowered token TTL), a retry delay up to notNewerMaxDelay. That
// refusal is not a failed duty — the hub authenticated this writer, and the
// current credential serves meanwhile — so the writer keeps the Lease and its
// certificate renewals, and the hub accepts a publish once the new credential
// outlives the current one.
func (w *credentialWriter) publishCredential(ctx context.Context, current identity) (time.Duration, error) {
	credential, err := w.publishOrRecover(ctx, current)
	if err == nil {
		w.notNewerDelay = 0
		return w.tokenRefreshDelay(credential), nil
	}
	if tunnelwire.ReasonOf(err) != tunnelwire.ReasonAccessCredentialNotNewer {
		return 0, err
	}
	w.succeeded()
	if w.notNewerDelay == 0 {
		w.notNewerDelay = w.retryInitialDelay
		w.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
			"cluster_id": current.ClusterID,
		}).Info("Remote-agent access credential not replaced yet: the hub keeps the current one, which outlives a credential of the configured token TTL; publishing again until it is accepted")
	} else {
		w.notNewerDelay = nextRetryDelay(w.notNewerDelay, max(notNewerMaxDelay, w.retryMaxDelay))
	}
	return w.notNewerDelay, nil
}

func (w *credentialWriter) publishOrRecover(ctx context.Context, current identity) (accessCredential, error) {
	credential, revision, err := w.publish(ctx, current)
	if err != nil {
		return accessCredential{}, w.adoptOnConflict(w.recoverAfter(ctx, current, err))
	}
	w.succeeded()
	w.logger.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{
		"cluster_id": current.ClusterID, "access_revision": revision,
	}).Info("Remote-agent published access credential")
	return credential, nil
}

// recoverAfter re-bootstraps only when the gateway rejected the identity
// itself. It first adopts an identity that a previous, briefly overlapping
// writer already recovered, so a Lease handover never recovers twice.
func (w *credentialWriter) recoverAfter(ctx context.Context, current identity, cause error) error {
	if !current.hasCertificate(w.now()) || !identityRecoveryRequired(cause) {
		return cause
	}
	if persisted, err := w.load(ctx); err == nil && persisted.hasCertificate(w.now()) && !persisted.sameCredential(current) {
		w.identityWritten()
		return errIdentityRotated
	}
	recovered, err := recoverIdentityAfterFailure(ctx, current, cause, w.now(), w.bootstrap)
	if err != nil {
		return err
	}
	w.succeeded()
	w.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
		"cluster_id":           recovered.ClusterID,
		"identity_revision":    recovered.IdentityRevision,
		"lifecycle_generation": recovered.LifecycleGeneration,
	}).Info("Remote-agent identity recovered")
	w.identityWritten()
	return errIdentityRotated
}

// adoptOnConflict turns "another writer persisted first" into a restart that
// serves and publishes the persisted identity instead of the one just issued.
func (w *credentialWriter) adoptOnConflict(err error) error {
	if errors.Is(err, errPersistedIdentityChanged) {
		w.identityWritten()
		return errIdentityRotated
	}
	return err
}

// nextRetryDelay doubles a retry delay up to its bound.
func nextRetryDelay(current, maximum time.Duration) time.Duration {
	if current < maximum/2 {
		return current * 2
	}
	return maximum
}

// wake performs a non-blocking send on a one-slot wake-up channel.
func wake(ch chan<- struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}
