// writer_test.go verifies the Lease-holder duties of the remote agent through
// injected operations: enrollment only when no identity is persisted, a publish
// at the start of every tenure, recovery that adopts an identity a previous
// writer already recovered, renewal that wakes the local serve loop and is
// retried without republishing, stepping down only after duties keep failing
// (healthy duties restart the clock, renewal-only failures never count, nor a
// credential the hub keeps longer — a lowered token TTL), the backoff reset,
// the compare-and-swap save, the spread adoption delay, and the wake of a
// fresh enrollment before its first publish.
package remoteagent

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// writerHarness records operation calls and serves scripted results.
type writerHarness struct {
	mu            sync.Mutex
	calls         []string
	persisted     identity
	bootstraps    []identity // results, in order
	bootstrapErrs []error    // per bootstrap call; nil past the end
	publishErrs   []error    // per publish call; nil past the end
	alwaysFail    error      // publish error once publishErrs is exhausted
	renewErrs     []error    // per renew call; nil past the end
	renewed       identity
	published     chan identity
	wakes         chan struct{}
	recovery      chan struct{}
	stepDowns     chan struct{} // nil: no election, the writer never steps down
	stepDownAfter time.Duration
	retryInitial  time.Duration
	retryMax      time.Duration
	attempts      []time.Time // every publish attempt, failed or not
	deadline      func(identity) time.Time
}

func (h *writerHarness) setAlwaysFail(err error) {
	h.mu.Lock()
	h.alwaysFail = err
	h.mu.Unlock()
}

func (h *writerHarness) publishAttempts() []time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]time.Time(nil), h.attempts...)
}

func newWriterHarness(persisted identity) *writerHarness {
	return &writerHarness{
		persisted:     persisted,
		published:     make(chan identity, 64),
		wakes:         make(chan struct{}, 64),
		recovery:      make(chan struct{}, 1),
		stepDownAfter: time.Hour,
		retryInitial:  10 * time.Millisecond,
		retryMax:      40 * time.Millisecond,
		deadline:      func(identity) time.Time { return time.Now().Add(time.Hour) },
	}
}

// nextErr pops the scripted error for call n, or fallback past the end.
func nextErr(scripted []error, n int, fallback error) error {
	if n < len(scripted) {
		return scripted[n]
	}
	return fallback
}

func (h *writerHarness) record(call string) {
	h.mu.Lock()
	h.calls = append(h.calls, call)
	h.mu.Unlock()
}

func (h *writerHarness) count(call string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, c := range h.calls {
		if c == call {
			n++
		}
	}
	return n
}

func (h *writerHarness) writer(t *testing.T) *credentialWriter {
	t.Helper()
	loggerConfig := logpkg.DefaultConfig()
	loggerConfig.Output = "discard"
	logger, err := logpkg.New(loggerConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	publishes, bootstraps, renewals := 0, 0, 0
	var stepDown func()
	if h.stepDowns != nil {
		stepDown = func() { h.stepDowns <- struct{}{} }
	}
	return &credentialWriter{
		stepDown:      stepDown,
		stepDownAfter: h.stepDownAfter,
		loadOrCreate: func(context.Context) (identity, error) {
			h.record("loadOrCreate")
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.persisted, nil
		},
		load: func(context.Context) (identity, error) {
			h.record("load")
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.persisted, nil
		},
		bootstrap: func(_ context.Context, base identity) (identity, error) {
			h.record("bootstrap")
			h.mu.Lock()
			defer h.mu.Unlock()
			err := nextErr(h.bootstrapErrs, bootstraps, nil)
			bootstraps++
			if err != nil {
				return identity{}, err
			}
			if len(h.bootstraps) == 0 {
				return identity{}, errors.New("unexpected bootstrap")
			}
			selected := h.bootstraps[0]
			h.bootstraps = h.bootstraps[1:]
			selected.InstallationID = base.InstallationID
			h.persisted = selected
			return selected, nil
		},
		renew: func(_ context.Context, current identity) (identity, error) {
			h.record("renew")
			h.mu.Lock()
			defer h.mu.Unlock()
			err := nextErr(h.renewErrs, renewals, nil)
			renewals++
			if err != nil {
				return identity{}, err
			}
			h.persisted = h.renewed
			return h.renewed, nil
		},
		publish: func(_ context.Context, current identity) (accessCredential, uint64, error) {
			h.record("publish")
			h.mu.Lock()
			err := nextErr(h.publishErrs, publishes, h.alwaysFail)
			publishes++
			h.attempts = append(h.attempts, time.Now())
			h.mu.Unlock()
			if err != nil {
				return accessCredential{}, 0, err
			}
			h.published <- current
			return accessCredential{ExpiresAt: time.Now().Add(time.Hour)}, uint64(publishes), nil
		},
		renewalDeadline:    func(current identity) time.Time { return h.deadline(current) },
		identityWritten:    func() { h.wakes <- struct{}{} },
		recovery:           h.recovery,
		tokenRefreshBefore: 5 * time.Minute,
		retryInitialDelay:  h.retryInitial,
		retryMaxDelay:      h.retryMax,
		now:                time.Now,
		logger:             logger,
	}
}

// startWriter runs one tenure and returns a stop function that waits for it.
func startWriter(t *testing.T, w *credentialWriter) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.run(ctx)
	}()
	return func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("writer did not stop with its Lease tenure")
		}
	}
}

func awaitPublish(t *testing.T, h *writerHarness) identity {
	t.Helper()
	select {
	case published := <-h.published:
		return published
	case <-time.After(5 * time.Second):
		t.Fatal("writer did not publish")
		return identity{}
	}
}

func writerTestIdentity(generation uint64, certificate string) identity {
	current := runtimeTestIdentity(time.Now())
	current.LifecycleGeneration = generation
	current.CertificatePEM = []byte(certificate)
	return current
}

func TestWriterEnrollsOnlyWhenNoIdentityIsPersisted(t *testing.T) {
	h := newWriterHarness(identity{InstallationID: "installation"})
	h.bootstraps = []identity{writerTestIdentity(1, "first")}
	stop := startWriter(t, h.writer(t))
	defer stop()

	published := awaitPublish(t, h)
	if string(published.CertificatePEM) != "first" || published.InstallationID != "installation" {
		t.Fatalf("published with %#v, want the bootstrapped identity", published)
	}
	if h.count("bootstrap") != 1 || len(h.wakes) != 1 {
		t.Fatalf("bootstraps=%d wakes=%d, want 1/1", h.count("bootstrap"), len(h.wakes))
	}
}

func TestWriterWithPersistedIdentityPublishesAtTenureStartWithoutEnrolling(t *testing.T) {
	h := newWriterHarness(writerTestIdentity(1, "current"))
	stop := startWriter(t, h.writer(t))
	defer stop()

	if published := awaitPublish(t, h); string(published.CertificatePEM) != "current" {
		t.Fatalf("published with %#v", published)
	}
	if h.count("bootstrap") != 0 {
		t.Fatal("a writer with a persisted identity must not enroll again")
	}
}

func TestWriterAdoptsIdentityAlreadyRecoveredByPreviousWriter(t *testing.T) {
	stale := writerTestIdentity(1, "stale")
	h := newWriterHarness(stale)
	h.publishErrs = []error{status.Error(codes.Unauthenticated, "agent certificate is not current")}
	w := h.writer(t)
	// The previous Lease holder recovered between this writer's load and publish.
	loadOrCreate := w.loadOrCreate
	first := true
	w.loadOrCreate = func(ctx context.Context) (identity, error) {
		selected, err := loadOrCreate(ctx)
		if first {
			first = false
			h.mu.Lock()
			h.persisted = writerTestIdentity(2, "recovered")
			h.mu.Unlock()
		}
		return selected, err
	}
	stop := startWriter(t, w)
	defer stop()

	if published := awaitPublish(t, h); published.LifecycleGeneration != 2 {
		t.Fatalf("published with generation %d, want the adopted recovery", published.LifecycleGeneration)
	}
	if h.count("bootstrap") != 0 {
		t.Fatal("writer recovered again instead of adopting the persisted recovery")
	}
}

func TestWriterRecoversRejectedIdentity(t *testing.T) {
	h := newWriterHarness(writerTestIdentity(1, "rejected"))
	h.publishErrs = []error{status.Error(codes.FailedPrecondition, "agent CA key changed; explicit recovery is required")}
	h.bootstraps = []identity{writerTestIdentity(2, "recovered")}
	stop := startWriter(t, h.writer(t))
	defer stop()

	if published := awaitPublish(t, h); published.LifecycleGeneration != 2 {
		t.Fatalf("published with generation %d, want the recovered identity", published.LifecycleGeneration)
	}
	if h.count("bootstrap") != 1 || len(h.wakes) != 1 {
		t.Fatalf("bootstraps=%d wakes=%d, want 1/1", h.count("bootstrap"), len(h.wakes))
	}
}

// A fresh enrollment wakes the serve loop (and so the tunnel, whose first
// connection activates the registration) before its first publish.
func TestWriterWakesFreshEnrollmentBeforePublishing(t *testing.T) {
	h := newWriterHarness(identity{InstallationID: "installation"})
	h.bootstraps = []identity{writerTestIdentity(1, "first")}
	w := h.writer(t)
	w.identityWritten = func() {
		h.record("wake")
		h.wakes <- struct{}{}
	}
	stop := startWriter(t, w)
	defer stop()

	awaitPublish(t, h)
	h.mu.Lock()
	defer h.mu.Unlock()
	want := []string{"loadOrCreate", "bootstrap", "wake", "publish"}
	if strings.Join(h.calls, ",") != strings.Join(want, ",") {
		t.Fatalf("calls = %v, want %v", h.calls, want)
	}
}

func TestWriterRetriesTransientPublishFailureWithoutRecovery(t *testing.T) {
	h := newWriterHarness(writerTestIdentity(1, "current"))
	h.publishErrs = []error{status.Error(codes.Unavailable, "connection refused")}
	stop := startWriter(t, h.writer(t))
	defer stop()

	awaitPublish(t, h)
	if h.count("publish") != 2 || h.count("bootstrap") != 0 {
		t.Fatalf("publishes=%d bootstraps=%d, want a plain retry", h.count("publish"), h.count("bootstrap"))
	}
}

func TestWriterDropsRecoveryRequestQueuedBeforeItsTenure(t *testing.T) {
	h := newWriterHarness(writerTestIdentity(1, "current"))
	h.recovery <- struct{}{}
	stop := startWriter(t, h.writer(t))
	defer stop()

	awaitPublish(t, h)
	time.Sleep(100 * time.Millisecond)
	if n := h.count("publish"); n != 1 {
		t.Fatalf("publishes = %d; a stale recovery request caused an extra rotation", n)
	}
}

func TestWriterProbesRecoveryRequestWithPublish(t *testing.T) {
	h := newWriterHarness(writerTestIdentity(1, "current"))
	stop := startWriter(t, h.writer(t))
	defer stop()

	awaitPublish(t, h)
	h.recovery <- struct{}{}
	awaitPublish(t, h)
	if h.count("bootstrap") != 0 {
		t.Fatal("a recovery request whose probe publish succeeded must not enroll")
	}
}

func TestWriterRenewsAtDeadlineAndWakesServe(t *testing.T) {
	h := newWriterHarness(writerTestIdentity(1, "old"))
	h.renewed = writerTestIdentity(1, "renewed")
	h.deadline = func(current identity) time.Time {
		if string(current.CertificatePEM) == "old" {
			return time.Now()
		}
		return time.Now().Add(time.Hour)
	}
	stop := startWriter(t, h.writer(t))
	defer stop()

	awaitPublish(t, h)
	select {
	case <-h.wakes:
	case <-time.After(5 * time.Second):
		t.Fatal("renewal did not wake the local serve loop")
	}
	if h.count("renew") != 1 {
		t.Fatalf("renewals = %d, want 1", h.count("renew"))
	}
}

func TestWriterRetriesFailedRenewalWithoutRepublishing(t *testing.T) {
	h := newWriterHarness(writerTestIdentity(1, "old"))
	h.renewed = writerTestIdentity(1, "renewed")
	h.renewErrs = []error{status.Error(codes.Unavailable, "gateway busy"), status.Error(codes.Internal, "store hiccup")}
	h.deadline = func(current identity) time.Time {
		if string(current.CertificatePEM) == "old" {
			return time.Now()
		}
		return time.Now().Add(time.Hour)
	}
	stop := startWriter(t, h.writer(t))
	defer stop()

	awaitPublish(t, h)
	select {
	case <-h.wakes:
	case <-time.After(10 * time.Second):
		t.Fatal("renewal never succeeded")
	}
	if h.count("renew") != 3 {
		t.Fatalf("renewals = %d, want 2 failures and 1 success", h.count("renew"))
	}
	if n := h.count("publish"); n != 1 {
		t.Fatalf("publishes = %d; a renewal retry must not rotate the access credential", n)
	}
}

func TestWriterStepsDownAfterFailingLongerThanTheBound(t *testing.T) {
	h := newWriterHarness(writerTestIdentity(1, "current"))
	h.alwaysFail = status.Error(codes.Unavailable, "no route to gateway")
	h.stepDowns = make(chan struct{}, 1)
	h.stepDownAfter = 60 * time.Millisecond
	w := h.writer(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.run(context.Background())
	}()
	select {
	case <-h.stepDowns:
	case <-time.After(5 * time.Second):
		t.Fatal("a writer failing past the bound did not step down")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the writer tenure did not end after stepping down")
	}
	if h.count("publish") < 2 {
		t.Fatalf("publishes = %d; the writer must retry before stepping down", h.count("publish"))
	}
}

// A lowered token TTL: the hub keeps the current credential, which outlives
// the one the writer issues, until it is close to its end. The writer keeps
// its Lease and its renewals and publishes again until the hub accepts.
func TestWriterKeepsTheLeaseWhileTheHubKeepsALongerCredential(t *testing.T) {
	h := newWriterHarness(writerTestIdentity(1, "old"))
	notNewer := tunnelwire.Error(codes.Aborted, tunnelwire.ReasonAccessCredentialNotNewer, "access credential rotation is stale")
	h.alwaysFail = notNewer
	h.renewed = writerTestIdentity(1, "renewed")
	h.deadline = func(current identity) time.Time {
		if string(current.CertificatePEM) == "old" {
			return time.Now() // renewed after nextDelay's one-second floor
		}
		return time.Now().Add(time.Hour)
	}
	h.stepDowns = make(chan struct{}, 1)
	// Far shorter than the refusals last: counted as failures, they would
	// hand the Lease over.
	h.stepDownAfter = 20 * time.Millisecond
	stop := startWriter(t, h.writer(t))
	defer stop()

	select {
	case <-h.wakes:
	case <-time.After(5 * time.Second):
		t.Fatal("the certificate renewal did not run while the hub kept the longer credential")
	}
	if n := h.count("publish"); n < 5 {
		t.Fatalf("publishes = %d; the writer must keep publishing while the hub refuses", n)
	}
	h.setAlwaysFail(nil) // the current credential is now close enough to its end
	awaitPublish(t, h)
	select {
	case <-h.stepDowns:
		t.Fatal("a credential the hub keeps longer made the writer step down")
	default:
	}
	if h.count("renew") != 1 || h.count("bootstrap") != 0 {
		t.Fatalf("renewals=%d bootstraps=%d, want one renewal and no recovery", h.count("renew"), h.count("bootstrap"))
	}
}

// A hub that answers NOT_NEWER authenticated the writer, so its duties are
// healthy again: one error after the refusals does not step down for a
// failure before them, however long they lasted.
func TestWriterNotNewerEndsAFailureRun(t *testing.T) {
	h := newWriterHarness(writerTestIdentity(1, "current"))
	notNewer := tunnelwire.Error(codes.Aborted, tunnelwire.ReasonAccessCredentialNotNewer, "access credential rotation is stale")
	blip := status.Error(codes.Unavailable, "blip")
	// The refusals wait 10+20+40+80+160 ms: well past stepDownAfter.
	h.publishErrs = []error{blip, notNewer, notNewer, notNewer, notNewer, notNewer, blip}
	h.stepDowns = make(chan struct{}, 1)
	h.stepDownAfter = 50 * time.Millisecond
	stop := startWriter(t, h.writer(t))
	defer stop()
	awaitPublish(t, h)
	select {
	case <-h.stepDowns:
		t.Fatal("one error after NOT_NEWER refusals stepped down for the failure before them")
	default:
	}
}

// The wait between NOT_NEWER refusals doubles up to two minutes, not to
// the retry ceiling: the current credential serves a whole token TTL past the
// moment the hub would accept, and each attempt costs the hub a handshake.
func TestWriterNotNewerBacksOffToTwoMinutes(t *testing.T) {
	h := newWriterHarness(writerTestIdentity(1, "current"))
	h.alwaysFail = tunnelwire.Error(codes.Aborted, tunnelwire.ReasonAccessCredentialNotNewer, "access credential rotation is stale")
	w := h.writer(t)
	w.retryInitialDelay, w.retryMaxDelay = time.Second, 10*time.Second
	want := []time.Duration{1, 2, 4, 8, 16, 32, 64, 120, 120}
	for i, seconds := range want {
		delay, err := w.publishCredential(context.Background(), h.persisted)
		if err != nil {
			t.Fatalf("refusal %d: %v", i, err)
		}
		if delay != seconds*time.Second {
			t.Fatalf("delay after refusal %d = %s, want %ds", i, delay, seconds)
		}
	}
}

// An older hub answers the same refusal without the reason: still a failed
// duty, as before.
func TestWriterCountsAStaleRotationWithoutTheReasonAsAFailure(t *testing.T) {
	h := newWriterHarness(writerTestIdentity(1, "current"))
	h.alwaysFail = status.Error(codes.Aborted, "access credential rotation is stale")
	h.stepDowns = make(chan struct{}, 1)
	h.stepDownAfter = 60 * time.Millisecond
	w := h.writer(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.run(context.Background())
	}()
	select {
	case <-h.stepDowns:
	case <-time.After(5 * time.Second):
		t.Fatal("a plain stale rotation past the bound did not step down")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the writer tenure did not end after stepping down")
	}
}

func TestWriterWithoutElectionNeverStepsDown(t *testing.T) {
	h := newWriterHarness(writerTestIdentity(1, "current"))
	h.alwaysFail = status.Error(codes.Unavailable, "no route to gateway")
	h.stepDownAfter = 30 * time.Millisecond
	stop := startWriter(t, h.writer(t))
	time.Sleep(300 * time.Millisecond)
	if n := h.count("publish"); n < 4 {
		t.Fatalf("publishes = %d; the only writer must keep retrying", n)
	}
	stop()
}

func TestWriterHealthyDutiesRestartTheStepDownClock(t *testing.T) {
	h := newWriterHarness(writerTestIdentity(1, "current"))
	h.publishErrs = []error{status.Error(codes.Unavailable, "blip")}
	h.stepDowns = make(chan struct{}, 1)
	h.stepDownAfter = 150 * time.Millisecond
	stop := startWriter(t, h.writer(t))
	defer stop()

	awaitPublish(t, h) // the retry after the blip succeeds
	time.Sleep(250 * time.Millisecond)
	// A fresh failure, long after the blip: the bound counts from here.
	h.setAlwaysFail(status.Error(codes.Unavailable, "no route to gateway"))
	h.recovery <- struct{}{}
	select {
	case <-h.stepDowns:
		t.Fatal("stepped down on the first failure after healthy duties")
	case <-time.After(60 * time.Millisecond):
	}
}

func TestWriterRenewalFailuresAloneNeverStepDown(t *testing.T) {
	h := newWriterHarness(writerTestIdentity(1, "old"))
	h.renewErrs = []error{
		status.Error(codes.Internal, "hub store down"), status.Error(codes.Internal, "hub store down"),
		status.Error(codes.Internal, "hub store down"), status.Error(codes.Internal, "hub store down"),
		status.Error(codes.Internal, "hub store down"), status.Error(codes.Internal, "hub store down"),
	}
	h.renewed = writerTestIdentity(1, "renewed")
	h.deadline = func(current identity) time.Time {
		if string(current.CertificatePEM) == "old" {
			return time.Now()
		}
		return time.Now().Add(time.Hour)
	}
	h.stepDowns = make(chan struct{}, 1)
	h.stepDownAfter = 50 * time.Millisecond
	stop := startWriter(t, h.writer(t))
	defer stop()

	awaitPublish(t, h)
	select {
	case <-h.stepDowns:
		t.Fatal("a renewal-only failure handed the Lease over; the next writer would only republish")
	case <-time.After(1500 * time.Millisecond):
	}
	if h.count("renew") < 3 || h.count("publish") != 1 {
		t.Fatalf("renewals=%d publishes=%d, want repeated renewals and no republish", h.count("renew"), h.count("publish"))
	}
}

func TestWriterBackoffRestartsAfterHealthyDuties(t *testing.T) {
	h := newWriterHarness(writerTestIdentity(1, "current"))
	h.retryMax = 400 * time.Millisecond
	failure := status.Error(codes.Unavailable, "no route to gateway")
	h.publishErrs = []error{failure, failure, failure, failure} // backoff grows to 160ms
	stop := startWriter(t, h.writer(t))
	defer stop()

	awaitPublish(t, h)
	h.setAlwaysFail(failure)
	h.recovery <- struct{}{}
	deadline := time.Now().Add(2 * time.Second)
	for len(h.publishAttempts()) < 7 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	attempts := h.publishAttempts()
	if len(attempts) < 7 {
		t.Fatalf("publish attempts = %d, want the post-recovery retry", len(attempts))
	}
	// attempts[5] is the failing probe after healthy duties; attempts[6] its retry.
	if gap := attempts[6].Sub(attempts[5]); gap >= 100*time.Millisecond {
		t.Fatalf("retry after healthy duties waited %s; the escalated backoff was not reset", gap)
	}
}

func TestWriterAdoptsIdentityPersistedByOverlappingWriter(t *testing.T) {
	h := newWriterHarness(identity{InstallationID: "installation"})
	w := h.writer(t)
	bootstrap := w.bootstrap
	w.bootstrap = func(ctx context.Context, base identity) (identity, error) {
		// The other writer saved first; this save's compare-and-swap loses.
		_, _ = bootstrap(ctx, base)
		h.mu.Lock()
		h.persisted = writerTestIdentity(1, "theirs")
		h.mu.Unlock()
		return identity{}, errPersistedIdentityChanged
	}
	h.bootstraps = []identity{writerTestIdentity(1, "ours")}
	stop := startWriter(t, w)
	defer stop()

	if published := awaitPublish(t, h); string(published.CertificatePEM) != "theirs" {
		t.Fatalf("published %q, want the identity the other writer persisted", published.CertificatePEM)
	}
	if h.count("bootstrap") != 1 {
		t.Fatalf("bootstraps = %d, want no second enrollment after adopting", h.count("bootstrap"))
	}
}

func TestIdentityStoreSaveRefusesToOverwriteAChangedIdentity(t *testing.T) {
	now := time.Now()
	base := signedTestIdentity(t, now, time.Hour)
	theirs := signedTestIdentity(t, now, time.Hour)
	ours := signedTestIdentity(t, now, time.Hour)
	client := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "identity", Namespace: "agent"}, Data: encodeIdentity(theirs),
	})
	store := newIdentityStore(client, "agent", "identity")
	if err := store.save(context.Background(), base, ours); !errors.Is(err, errPersistedIdentityChanged) {
		t.Fatalf("save over a changed identity: err = %v", err)
	}
	persisted, err := store.load(context.Background())
	if err != nil || !persisted.sameCredential(theirs) {
		t.Fatalf("persisted identity was overwritten: %v", err)
	}
	if err := store.save(context.Background(), theirs, ours); err != nil {
		t.Fatalf("save from the persisted base: %v", err)
	}
}

func TestPersistedIdentitySwitchSpreadsRenewalAndAdoptsRecoveryAtOnce(t *testing.T) {
	now := time.Now()
	current := signedTestIdentity(t, now, time.Hour)
	client := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "identity", Namespace: "agent"}, Data: encodeIdentity(current),
	})
	runner := &runtime{
		cfg:          agentconfig.AgentRuntimeConfig{RenewalSwitchSpread: 5 * time.Minute},
		identities:   newIdentityStore(client, "agent", "identity"),
		now:          time.Now,
		switchJitter: func(window time.Duration) time.Duration { return window },
	}
	update := func(data map[string][]byte) {
		t.Helper()
		secret, err := client.CoreV1().Secrets("agent").Get(context.Background(), "identity", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		secret.Data = data
		if _, err := client.CoreV1().Secrets("agent").Update(context.Background(), secret, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, changed := runner.persistedIdentitySwitch(context.Background(), current); changed {
		t.Fatal("unchanged Secret reported as changed")
	}

	update(encodeIdentity(signedTestIdentity(t, now, time.Hour)))
	delay, changed := runner.persistedIdentitySwitch(context.Background(), current)
	if !changed || delay != 5*time.Minute {
		t.Fatalf("renewal: changed=%v delay=%s, want a spread adoption within 5m", changed, delay)
	}

	recovered := signedTestIdentity(t, now, time.Hour)
	recovered.LifecycleGeneration = 2
	update(encodeIdentity(recovered))
	if delay, changed := runner.persistedIdentitySwitch(context.Background(), current); !changed || delay != 0 {
		t.Fatalf("recovery: changed=%v delay=%s, want immediate adoption", changed, delay)
	}

	update(map[string][]byte{identitySchemaKey: []byte("1"), installationIDKey: []byte("installation")})
	if _, changed := runner.persistedIdentitySwitch(context.Background(), current); changed {
		t.Fatal("an identity without a certificate must not replace a working one")
	}
}

func TestRenewalSwitchDelayIsCappedByHalfTheOldLeafValidity(t *testing.T) {
	now := time.Now()
	current := writerTestIdentity(1, "old")
	current.CertificateExpires = now.Add(4 * time.Minute)
	renewed := writerTestIdentity(1, "new")
	full := func(window time.Duration) time.Duration { return window }
	if got := renewalSwitchDelay(current, renewed, now, 5*time.Minute, full); got != 2*time.Minute {
		t.Fatalf("delay = %s, want half the 4m remaining validity", got)
	}
	if got := renewalSwitchDelay(current, renewed, now, 0, full); got != 0 {
		t.Fatalf("zero spread delay = %s, want immediate", got)
	}
	current.CertificateExpires = now.Add(-time.Second)
	if got := renewalSwitchDelay(current, renewed, now, 5*time.Minute, full); got != 0 {
		t.Fatalf("expired old leaf delay = %s, want immediate", got)
	}
}

func TestSameCredentialComparesTheGatewayFacingIdentity(t *testing.T) {
	base := writerTestIdentity(1, "certificate")
	if !base.sameCredential(base) {
		t.Fatal("identity differs from itself")
	}
	for name, mutate := range map[string]func(*identity){
		"certificate":          func(i *identity) { i.CertificatePEM = []byte("other") },
		"lifecycle generation": func(i *identity) { i.LifecycleGeneration++ },
		"identity revision":    func(i *identity) { i.IdentityRevision++ },
		"cluster":              func(i *identity) { i.ClusterID = "rc-other" },
		"installation":         func(i *identity) { i.InstallationID = "other" },
	} {
		candidate := base
		mutate(&candidate)
		if base.sameCredential(candidate) {
			t.Fatalf("a different %s compared equal", name)
		}
	}
}
