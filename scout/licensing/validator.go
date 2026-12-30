// validator.go provides background online validation of the license.
// Runs a periodic ticker (default 48h) that calls provider.Validate().
// On success: updates storage (the license file on disk, or the scout-license Secret in a
// cluster), triggers reload.
// On failure: logs warning, lets offline grace handle eventual StateInvalid
// (the platform's own refusal, PermanentError.IsVerdict, forces StateInvalid immediately).
// After a refusal, and after a check that got no answer, the platform is asked again at a
// growing interval (nextInterval).
// Without a license nothing is asked, and air-gapped ones (TTL=0) are never validated online.
// A ReadOnly validator is an observer: same checks, verdict applied to its own
// process, nothing written — follower replicas and consumer roles run one.
package licensing

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// maxRetryPause bounds the growing pause between repeated checks. A refusal lifted on the
// platform's side reaches the hub within it, without anyone entering the key; so does a refusal
// the hub has not heard of because its checks got no answer.
const maxRetryPause = 6 * time.Hour

// ValidatorConfig holds configuration for the validation loop.
type ValidatorConfig struct {
	ValidationInterval time.Duration // default: 48h (from SCOUT_LICENSE_VALIDATION_INTERVAL)
	OfflineGraceDays   int           // default: 14 (from SCOUT_LICENSE_OFFLINE_GRACE_DAYS)

	// InvalidRetryInterval, when > 0, is the fast re-validation cadence used
	// while the manager is in StateInvalid (offline grace exceeded), so a
	// reconnect auto-recovers within minutes instead of waiting the full
	// ValidationInterval. From SCOUT_LICENSE_INVALID_RETRY_INTERVAL.
	// 0 → disabled (falls back to ValidationInterval).
	// For a license the platform refused, and after a check without an answer while the
	// license is in force, it is only the first pause (growingPause).
	InvalidRetryInterval time.Duration

	// FileRevalidateMinInterval is the rate floor for validations triggered by a change to
	// the license FILE (LicenseValidator.RevalidateNow).
	//
	// It paces whatever writes to a directory, and a sync client in a rename storm is
	// not a human. <=0 disables throttling.
	// Default: 60s (SCOUT_LICENSE_FILE_REVALIDATE_MIN_INTERVAL).
	FileRevalidateMinInterval time.Duration

	// ReadOnly makes this validator an OBSERVER: it asks the platform about the
	// license this process holds and applies the answer to THIS process's manager, but never
	// writes the store. A success refreshes the certificate in memory only; a refusal is
	// applied exactly as for the writer.
	//
	// Why it exists: a refusal changes the memory of the process that got it, not the Secret,
	// which follower replicas and the consumer roles (kube-proxy, scout-pf) read the license
	// from. So every process asks for itself. Writing stays the leader's: replicas writing
	// the shared Secret is the exact loop RunWhenLeader prevents.
	ReadOnly bool

	// Skip, when set, is asked at the start of every validation; true skips it. The observer
	// on a leader-elected replica uses it to stand down while that replica leads, since the
	// writing validator already asks the platform there.
	Skip func() bool

	// Successor, when set, takes over the check this validator still owes when its epoch ends
	// (RunEpoch): the observer of the same replica, for the leader-only writer. The observer
	// skipped while the writer asked, so it knows nothing of a check that got no answer, and
	// would leave the license unchecked for up to a whole interval.
	Successor *LicenseValidator
}

// LicenseValidator runs periodic online validation of a license.
type LicenseValidator struct {
	manager    *LicenseManager
	provider   OnlineLicenseProvider
	storage    LicenseStorage
	k8sStorage LicenseSecretStorage // non-nil inside a cluster (writes the license to its Secret)
	config     ValidatorConfig
	logger     *logpkg.Logger
	done       chan struct{}

	// kick wakes the loop when something other than its own timer changes the state: a
	// license turning invalid (fast retry, when InvalidRetryInterval > 0) or a license
	// appearing where there was none (the startup check below).
	kick *revalidationKick

	// startupPending is true from Start until this validator has dealt with the license held.
	// The startup check is meant to ask the platform on every start, but a license
	// that reaches the manager only through the Secret watcher arrives after it: the check found
	// nothing to ask about. While it is pending, every wake-up of the loop (a kick or the timer)
	// is that check, late, and skips the debounce — otherwise a revoked license would
	// keep working for up to 48 hours after a restart.
	//
	// Cleared once the platform is asked, or for an air-gapped license; a check that got no answer
	// is unanswered's to repeat. Still pending after Skip: the writer has the check for now, and
	// should this replica stop leading before the writer got a yes, the check is ours to make.
	// Pending again when the answer was about a license replaced meanwhile: nobody here has
	// asked about the one held now.
	startupPending atomic.Bool

	// unanswered counts the checks in a row that ended with neither a yes nor a refusal: no
	// connection, an error of the platform's or of a proxy's, a certificate that cannot be
	// trusted, a cluster identity that cannot be read. The license stays as it is (offline grace
	// bounds that), but the check is still owed, so it is repeated at a growing pause and past
	// the debounce rather than after a whole ValidationInterval.
	unanswered atomic.Int32

	// confirmedBefore is the manager's Confirmations when the check now owed came due. A yes
	// since then, to the writer beside this observer or to a key entered here, settles it
	// (confirmedSince); one from before does not, however well it vouches for the certificate.
	confirmedBefore atomic.Int64

	// refusals counts the platform's refusals of refusedKey in a row, for the growing pause
	// between them. Back to zero on a success and when another certificate is read, and it
	// starts over with another key. refusedKey is guarded by mu.
	refusals   atomic.Int32
	refusedKey string

	// ended is set when the license passes its last day: the next turn of the loop asks the
	// platform past the debounce: a renewed license looks like an ended one until the platform
	// is asked.
	ended atomic.Bool

	// mu serializes performValidation across the periodic loop and the file watcher's
	// RevalidateNow, so the two never race on storage.Save + manager.Reload. Needed since
	// a file change became a trigger.
	//
	// No deadlock against the manager's RWMutex: the manager calls the validator only through
	// the OnStateChange callback registered in the constructor, which takes no lock of ours
	// and no lock of the manager's — an atomic load and one non-blocking channel send — so it
	// cannot wait on anything, whatever the caller happens to hold. The Resolver depends on
	// applyState firing callbacks outside its lock: onManagerChanged holds r.mu while reading
	// m.State(). Keep BOTH facts in mind before adding anything to a manager callback.
	//
	// lastCall is the rate-floor clock, stamped by EVERY validation rather than only the
	// forced ones: the floor bounds how often this machine talks to the platform, and a
	// periodic run that finished a second ago has already spent that budget.
	mu       sync.Mutex
	lastCall time.Time
}

// NewLicenseValidator creates a new validator. storage is the on-disk license store,
// k8sStorage the K8s Secret store — pass a normalized value via AsLicenseSecretStorage (nil
// outside a cluster).
func NewLicenseValidator(
	manager *LicenseManager,
	provider OnlineLicenseProvider,
	storage LicenseStorage,
	k8sStorage LicenseSecretStorage,
	cfg ValidatorConfig,
	log *logpkg.Logger,
) *LicenseValidator {
	v := &LicenseValidator{
		manager:  manager,
		provider: provider,
		storage:  storage,
		config:   cfg,
		logger:   log,
		done:     make(chan struct{}),
	}
	// Assign only when non-nil. Callers pass a normalized value (AsLicenseSecretStorage
	// returns a TRUE nil interface for a nil concrete store), so this guard correctly
	// leaves the field nil outside a cluster (v.k8sStorage != nil == false → disk path)
	// rather than a non-nil interface wrapping a nil pointer.
	if k8sStorage != nil {
		v.k8sStorage = k8sStorage
	}

	// Subscribe HERE and not in Start, for two independent reasons.
	//
	// OnStateChange has no unsubscribe — the manager's callback slice only grows. Start and
	// Stop are a cycle (RunEpoch runs them on every leadership change), so subscribing
	// there would add one live callback per cycle, for the life of the process.
	//
	// The subscription also pins this validator in the manager for the manager's lifetime.
	// Both live as long as the app, so that costs nothing here — but it does mean a
	// per-request or per-connection validator must never be built against a long-lived
	// manager.
	//
	// What wakes the loop:
	//   - a license turning invalid, only with fast retry on: without it nextInterval and
	//     checkAndValidate's debounce both fall back to ValidationInterval, so such a kick
	//     would validate nothing and re-arm on the same 48 hours (cfg is fixed after
	//     construction, so deciding once is safe);
	//   - a license appearing where there was none, always: the loop answers it past the
	//     debounce only while a check is owed (checkOwed), so any other appearance of a key
	//     the platform has said yes to here costs one look at the debounce;
	//   - a license passing its last day (ended);
	//   - any state but no-license while the startup check is still pending: a license can
	//     arrive through a state without data first (an identity read that failed makes it
	//     Invalid with nothing loaded), and the transition that finally brings it starts from
	//     that state, not from no-license;
	//   - another certificate read while a refusal stands (OnCertificateReplaced): a key was
	//     entered, perhaps on another replica, so the refusal may be over and the pause
	//     between checks, by now hours long, must not hold the answer back.
	fastRetry := cfg.InvalidRetryInterval > 0
	v.kick = newRevalidationKick()
	manager.OnStateChange(func(oldState, newState LicenseState) {
		// Decided from the ARGUMENTS rather than by calling v.needsFastRetry(), which
		// would read back through the manager we are being called by. Nothing here
		// takes a lock, so no assumption about what the caller holds is needed.
		appeared := newState != StateNoLicense && (oldState == StateNoLicense || v.startupPending.Load())
		if newState == StateExpired {
			v.ended.Store(true)
		}
		if (fastRetry && fastRetryState(newState)) || appeared || newState == StateExpired {
			v.kick.signal()
		}
	})
	manager.OnCertificateReplaced(func() {
		v.refusals.Store(0)
		v.kick.signal()
	})
	return v
}

// Start runs the validation loop. Blocks until ctx is cancelled.
// Always validates once on startup, then ticks periodically (48h).
// Reusable: can be called multiple times after Stop() returns.
// Each Stop() reinitializes the done channel for the next Start() cycle.
//
// The loop wakes on two things, and the second one is why it is not a plain ticker. A timer
// alone fixes the cadence at the moment it is armed, and the state it is armed from can be
// overtaken: the offline-grace ceiling is applied by the manager on its own one-minute tick,
// so a license that lapses mid-run would otherwise keep the 48-hour cadence it was given
// while still Active — and a machine that reconnects would go on refusing to work for up to
// two days. The kick is the manager telling us that has happened, or that a license has
// appeared after a startup check that found none (see startupPending).
func (v *LicenseValidator) Start(ctx context.Context) {
	defer close(v.done)

	// Always validate on startup (regardless of LastValidated). A validation that finds no
	// license leaves startupPending set.
	v.startupPending.Store(true)
	v.unanswered.Store(0)
	v.confirmedBefore.Store(v.manager.Confirmations())
	v.ended.Store(false)
	v.runValidation(ctx)

	// Any kick from before this point is stale when the validation above asked the platform: it
	// can only describe a transition that happened while the loop was not running (the
	// license reloaded after the constructor, or a state change during a leadership gap),
	// and that validation was about the current state regardless. While the startup check is
	// still pending, a kick may announce the license it missed — one the Secret watcher loaded
	// meanwhile — and is kept for the loop.
	if !v.startupPending.Load() {
		v.answered()
	}

	timer := time.NewTimer(v.untilNext())
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-v.kick.C():
			// select picks at random among ready cases, so a kick delivered as we shut down
			// could otherwise win over ctx.Done() and buy one more round-trip.
			if ctx.Err() != nil {
				return
			}
			v.wake(ctx)
			// Unlike the branch below, this timer has NOT fired — stop it before re-arming.
			timer.Stop()
			timer.Reset(v.untilNext())
		case <-timer.C:
			v.wake(ctx)
			timer.Reset(v.untilNext())
		}
	}
}

// wake is one turn of the loop. While a check is owed — the startup one still pending, or one
// that got no answer — it is that check, past the debounce, unless the platform has
// said yes in this process since (a key entered or requested here, or the leading writer's
// success — asking again would only repeat the answer). Otherwise it is the debounced
// checkAndValidate.
//
// Then it drops a pending kick, unless the startup check is still pending: our own validation
// may have moved the state and thus kicked us, and such a kick is stale by construction — it
// reports the state this validation just produced, and acting on it would send us straight
// back out to the platform. While the startup check is pending, the kick may announce the
// license that arrived meanwhile.
func (v *LicenseValidator) wake(ctx context.Context) {
	ended := v.ended.Swap(false) // before the request: an end that comes during it is a new one
	switch {
	case !v.startupPending.Load() && !ended && v.unanswered.Load() == 0:
		v.checkAndValidate(ctx)
	case !ended && v.checkOwed() && v.confirmedSince():
		v.startupPending.Store(false)
		v.unanswered.Store(0)
	default:
		v.runValidation(ctx)
	}
	if !v.startupPending.Load() {
		v.answered()
	}
}

// answered forgets the kicks the turn just made has answered. Not the one of a license that ended
// while the turn waited for the platform: the request may have left before the end.
func (v *LicenseValidator) answered() {
	v.kick.drain()
	if v.ended.Load() {
		v.kick.signal()
	}
}

// nextInterval picks the re-validation cadence for the next cycle: retryInterval when the
// license needs watching, a growing pause while a check of a license in force is still owed,
// maxRetryPause while the license is past its last day — it may be renewed hours or days
// later — otherwise the steady-state ValidationInterval.
// InvalidRetryInterval <= 0 disables fast retry.
//
// Fast retry never applies to the no-license state — there is nothing to bootstrap
// (performValidation early-returns on data==nil), so fast-retrying no-license would spin a
// pure no-op.
func (v *LicenseValidator) nextInterval() time.Duration {
	switch {
	case v.fastRetry():
		return v.retryInterval()
	case v.config.InvalidRetryInterval > 0 && v.checkOwed():
		// Never later than a check that did get its answer.
		return min(v.growingPause(v.unanswered.Load()), v.config.ValidationInterval)
	case v.manager.State() == StateExpired:
		return min(maxRetryPause, v.config.ValidationInterval)
	default:
		return v.config.ValidationInterval
	}
}

// untilNext is how long the loop sleeps: the rest of the interval since the platform's last yes
// here, so a turn that found the check not due yet, or came between two of them, does not
// put the next one off by a whole interval. Repeats keep their full pause.
func (v *LicenseValidator) untilNext() time.Duration {
	interval := v.nextInterval()
	if data := v.manager.Data(); data != nil && !v.fastRetry() && !v.checkOwed() {
		if rest := interval - v.sinceYes(data); rest > 0 {
			return rest
		}
	}
	return interval
}

// sinceYes is the time since the platform last said yes to this license in this process, which
// is what an ordinary check is due by. The certificate's issue time will not do: the leader
// renews it in the Secret, and a replica reading that would take the leader's yes for its own
// and never get to ask. A license nobody here has asked about is due (time.Since of the zero
// time is the longest duration there is).
func (v *LicenseValidator) sinceYes(data *LicenseData) time.Duration {
	return time.Since(v.manager.LastConfirmed(data.LicenseKey))
}

// checkOwed reports whether the license held still waits for a check: the last ones got no
// answer, or the startup check has not been made.
func (v *LicenseValidator) checkOwed() bool {
	return v.manager.Data() != nil && (v.unanswered.Load() > 0 || v.startupPending.Load())
}

// confirmedSince reports whether the certificate held is one the platform gave this process
// after the owed check came due.
func (v *LicenseValidator) confirmedSince() bool {
	return v.manager.Confirmations() > v.confirmedBefore.Load() && v.manager.IsConfirmedCertificate()
}

// retryInterval is the pause before the next check of a license that is not in force:
// InvalidRetryInterval while the platform is out of reach, so a restored connection is
// noticed in minutes. After a refusal it grows: the hub goes on working on
// the free seats, so a key nobody replaces would otherwise ask every two minutes for years.
func (v *LicenseValidator) retryInterval() time.Duration {
	if v.manager.PlatformRefused() {
		return v.growingPause(v.refusals.Load())
	}
	return v.config.InvalidRetryInterval
}

// growingPause is the pause after the given number of checks in a row that did not end in a
// yes: InvalidRetryInterval at first, doubled with each one more, up to maxRetryPause.
func (v *LicenseValidator) growingPause(checks int32) time.Duration {
	pause := v.config.InvalidRetryInterval
	limit := min(maxRetryPause, v.config.ValidationInterval)
	for range checks - 1 {
		if pause >= limit {
			break
		}
		pause = min(2*pause, limit)
	}
	return pause
}

// fastRetry reports whether the short cadence is both needed and turned on.
func (v *LicenseValidator) fastRetry() bool {
	return v.config.InvalidRetryInterval > 0 && v.needsFastRetry()
}

// needsFastRetry reports whether this cycle should use the short cadence: either the
// platform has REFUSED — a condition that can lift at any moment, and only a round-trip
// can tell — or the license has lapsed for lack of contact.
//
// Keyed on the refusal itself rather than on the state it produces. The two coincide only
// because applyState will not hand entitlement back under a standing verdict, and the
// cadence must not depend on that: the failure would be silent, checks merely become rarer.
func (v *LicenseValidator) needsFastRetry() bool {
	return v.manager.PlatformRefused() || fastRetryState(v.manager.State())
}

// fastRetryState is the state half of needsFastRetry, split out so the loop and the
// state-change callback cannot disagree about which transitions are worth waking for fast
// retry. The callback judges that half by the new state alone; this keeps that judgment
// identical to the one the loop makes a moment later.
//
// StateNoLicense is deliberately absent (there is nothing to bootstrap — performValidation
// early-returns on data == nil).
func fastRetryState(s LicenseState) bool {
	return s == StateInvalid
}

// Stop waits for the validation loop to exit.
// After Stop returns, reinitializes done channel so Start can be called again
// (RunWhenLeader pattern: leadership lost -> Stop -> leadership gained -> Start).
func (v *LicenseValidator) Stop() {
	<-v.done
	v.done = make(chan struct{}) // prepare for next Start/Stop cycle
}

// RunEpoch runs the validator for one leadership epoch: Start until ctx ends, then Stop,
// so the next epoch can Start again. It is what a LeaseManager consumer registers
// (RunWhenLeader calls the consumer once per epoch and never calls Stop): a bare Start
// there closed done at the end of the first epoch and again at the end of the second —
// a panic on a closed channel, recovered and logged as the consumer panicking.
// Stop is deferred: a panic inside Start still closes done, and the next epoch must find
// a fresh channel rather than the closed one.
//
// A check still owed at the end goes to the Successor.
func (v *LicenseValidator) RunEpoch(ctx context.Context) {
	defer v.Stop()
	v.Start(ctx)
	if v.config.Successor != nil && v.checkOwed() && !v.confirmedSince() {
		v.config.Successor.takeOver()
	}
}

// Successor is the validator that takes over a check owed at the end of an epoch, nil if none.
func (v *LicenseValidator) Successor() *LicenseValidator { return v.config.Successor }

// takeOver makes this validator owe a check another one could not finish, and wakes its loop.
// Counted as a check without an answer: should the loop still have to skip, it comes back to
// it in InvalidRetryInterval.
func (v *LicenseValidator) takeOver() {
	v.confirmedBefore.Store(v.manager.Confirmations())
	v.unanswered.CompareAndSwap(0, 1)
	v.kick.signal()
}

// checkAndValidate runs a validation cycle only if the interval has elapsed since the
// platform's last yes here (sinceYes). Used by an ordinary turn of the loop. A license that is
// not in force is asked about at every turn: a yes that could not be stored left it so, and
// must not put off the one that will.
func (v *LicenseValidator) checkAndValidate(ctx context.Context) {
	data := v.manager.Data()
	if data == nil || data.TTL == 0 {
		return
	}
	if !v.fastRetry() && v.sinceYes(data) < v.nextInterval() {
		return // not due yet
	}
	v.runValidation(ctx)
}

// runValidation is the ONLY entry to performValidation. It serializes callers — the
// periodic loop and the file watcher — and stamps the rate-floor clock.
func (v *LicenseValidator) runValidation(ctx context.Context) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.lastCall = time.Now()
	v.performValidation(ctx)
}

// RevalidateNow runs an immediate validation on demand: today, when the file watcher finds
// a certificate the platform never confirmed to this process.
//
// Throttled, and the throttle is load-bearing rather than defensive. The trigger is a FILE
// CHANGE, and anything from a sync client over the config directory to a shell loop
// produces those without limit. The 500ms fsnotify debounce collapses a burst; only this
// bounds a stream.
//
// It runs beside the loop and does not re-arm its timer: a check that gets no answer here is
// repeated only when the loop next wakes. No hub in a cluster takes this path (the hook is set
// only without leader election).
func (v *LicenseValidator) RevalidateNow(ctx context.Context) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.config.FileRevalidateMinInterval > 0 && !v.lastCall.IsZero() &&
		time.Since(v.lastCall) < v.config.FileRevalidateMinInterval {
		v.logInfo("file-triggered revalidation throttled (within %s of the previous validation)",
			v.config.FileRevalidateMinInterval)
		return
	}
	v.lastCall = time.Now()
	v.performValidation(ctx)
}

// performValidation runs a single validation unconditionally. Reached through runValidation
// (the startup check, on time or late, and checkAndValidate when due) and RevalidateNow.
func (v *LicenseValidator) performValidation(ctx context.Context) {
	data := v.manager.Data()
	if data == nil {
		return // no license loaded
	}
	// Air-gapped: never validate online
	if data.TTL == 0 {
		v.startupPending.Store(false)
		v.unanswered.Store(0)
		return
	}
	// Leaves both marks as they are: a check owed stays owed until this replica may ask.
	if v.config.Skip != nil && v.config.Skip() {
		return
	}
	// This is the check the start was meant to make; if it gets no answer, noAnswer repeats it.
	v.startupPending.Store(false)
	v.confirmedBefore.Store(v.manager.Confirmations())

	v.logInfo("starting online validation (last: %s)", formatLastValidated(data.IssuedAt))

	// Skipping on a collection failure is safe because the CEILING, not this loop, bounds a
	// machine that cannot identify itself: no fresh certificate means IssuedAt stops
	// advancing, and applyState invalidates once the grace window closes.
	//
	// The file watcher is no safety net here: it only fires when the FILE changes.
	fp, fpErr := getVectorVia(ctx, v.manager.FingerprintProvider())
	if fpErr != nil {
		v.logWarn("hub identity unavailable, skipping validation: %v", fpErr)
		v.noAnswer(ctx)
		return
	}
	// The previous scheme is no precondition for being identified: a failure here does
	// not cost the validation.
	fpPrev, prevErr := getPrevVectorVia(ctx, v.manager.FingerprintProvider())
	if prevErr != nil {
		v.logWarn("previous-scheme vector unavailable, sending current only: %v", prevErr)
	}

	result, err := v.provider.Validate(ctx, data.LicenseKey, fp, fpPrev)
	pemBytes := result.PEM
	if err != nil {
		v.handleValidationFailure(ctx, data, err)
		return
	}

	// A 200 is a CLAIM of success, not proof of it. Everything below acts on that claim —
	// the verdict is dropped, the grace anchor moves forward — so the certificate has to
	// be verified first.
	//
	// A bad certificate is a transient failure, not a verdict: it says the answer could
	// not be trusted, which is the same position as no answer at all. Offline grace then
	// bounds how long that can continue.
	verified, verifyErr := v.manager.VerifyCertificate(pemBytes)
	if verifyErr != nil {
		v.logWarn("platform returned a certificate that does not verify, treating as transient: %v", verifyErr)
		v.noAnswer(ctx)
		return
	}
	// Genuine is not fresh: the certificate must also answer this request. Transient, for the
	// same reason.
	if !result.Answers(verified) {
		v.logWarn("%s, treating as transient", result.FreshnessFailure(verified))
		v.noAnswer(ctx)
		return
	}

	unlock := v.manager.LockInstall()
	defer unlock()
	if !v.stillHeld(data) {
		return
	}

	// Recorded BEFORE the write. The file watcher decides whether a certificate needs
	// checking by comparing it against this anchor, so setting it afterwards leaves a
	// window in which our own certificate looks foreign and earns a redundant round-trip.
	v.manager.NoteConfirmed(verified)

	// Success: the platform accepted this hub, so any verdict it sent earlier has
	// demonstrably stopped being true. This is the
	// only place that can assert that, which is why the message is cleared here and
	// not on ordinary state updates (see LicenseManager.applyState).
	v.manager.ClearStatusMessage()
	v.refusals.Store(0)
	v.unanswered.Store(0)

	// Persist the fresh certificate. It is not just the license — it is the RECORD of this
	// success: the platform re-signed it just now, so its issue time is what the offline
	// grace ceiling measures from. That is why the manager has to end up holding it, and not
	// merely the disk.
	v.persistValidatedCertificate(ctx, pemBytes)

	v.logInfo("online validation successful")
}

// stillHeld reports whether the license the platform was asked about is still the one held. An
// administrator may have replaced or removed it while the platform answered, and an answer about
// the old one, a refusal and a success alike, must not touch the new. The new one then still
// waits for its own check (startupPending). Called under LockInstall.
func (v *LicenseValidator) stillHeld(data *LicenseData) bool {
	if v.manager.Holds(data) {
		return true
	}
	v.logInfo("the license was replaced while the platform answered about the previous one; the answer is ignored")
	v.unanswered.Store(0)
	v.startupPending.Store(true)
	return false
}

// noAnswer records a check that ended with neither a yes nor a refusal: the loop repeats it
// (see unanswered). Called after the state is settled, which the pause depends on. A loop that
// is ending has no next check to announce; the check stays owed for RunEpoch to hand over.
func (v *LicenseValidator) noAnswer(ctx context.Context) {
	checks := v.unanswered.Add(1)
	if ctx.Err() == nil {
		v.logInfo("no answer about the license (%d in a row), the next check is in %s", checks, v.nextInterval())
	}
}

func (v *LicenseValidator) handleValidationFailure(ctx context.Context, data *LicenseData, err error) {
	v.logWarn("online validation failed: %v", err)
	unlock := v.manager.LockInstall()
	defer unlock()
	if !v.stillHeld(data) {
		return
	}
	if perm, ok := err.(*PermanentError); ok && perm.IsVerdict() {
		v.logWarn("license refused by the licensing API (status %d, %s)", perm.StatusCode, perm.Code)
		if v.refusedKey != data.LicenseKey {
			v.refusals.Store(0)
			v.refusedKey = data.LicenseKey
		}
		v.refusals.Add(1)
		v.unanswered.Store(0)
		v.manager.ForceStateWithMessage(data, StateInvalid, perm.Message)
		return
	}
	if computeOnlineState(data, v.config.OfflineGraceDays, time.Now()) == StateInvalid {
		v.logWarn("offline grace exceeded (%d days), marking invalid", v.config.OfflineGraceDays)
		v.manager.ForceOutOfContact(data)
	}
	v.noAnswer(ctx)
}

func (v *LicenseValidator) persistValidatedCertificate(ctx context.Context, pemBytes []byte) {
	if len(pemBytes) == 0 {
		return
	}
	if v.config.ReadOnly {
		// Observer: the fresh certificate is this process's record of the platform's yes (the
		// grace ceiling measures from its issue time), so the manager takes it — the store does
		// not. The leader's next write reaches this process through the Secret watcher.
		if err := v.manager.ReloadFromBytes(pemBytes, nil); err != nil {
			v.logWarn("reload after observed validation: %v", err)
		}
		return
	}
	if v.k8sStorage != nil {
		v.saveToSecret(ctx, pemBytes)
		if err := v.manager.ReloadFromBytes(pemBytes, nil); err != nil {
			v.logWarn("reload after validation update: %v", err)
		}
		return
	}
	if err := v.storage.Save(pemBytes); err != nil {
		v.logWarn("failed to save updated license: %v", err)
		return
	}
	if err := v.manager.Reload(); err != nil {
		v.logWarn("reload after validation update: %v", err)
	}
}

// saveToSecret writes the refreshed certificate to the K8s Secret via a partial update,
// preserving keys it does not name (storage.key, and anything else).
//
// The time of the last confirmation needs no record of its own: the certificate carries its
// issue time inside the signature.
//
// Readers decrypt whatever they find beside a salt, so a certificate that could not be encrypted
// is not written: in the clear it would read as damaged on every replica, and nothing would mend
// it but entering the key again. The older certificate stays there and the fresh one here, until
// the next validation writes.
func (v *LicenseValidator) saveToSecret(ctx context.Context, updatedPEM []byte) {
	if len(updatedPEM) == 0 {
		return
	}

	dataToStore := updatedPEM
	if v.storage.EncryptionConfig().Enabled {
		stored, err := v.k8sStorage.GetSecretData(ctx)
		if err != nil {
			v.logWarn("the refreshed license is not saved, its Secret could not be read: %v", err)
			return
		}
		if salt := stored[secretKeySalt]; len(salt) > 0 {
			if dataToStore, err = encryptWithSalt(updatedPEM, salt); err != nil {
				v.logWarn("the refreshed license is not saved, it could not be encrypted: %v", err)
				return
			}
		}
	}

	if err := v.k8sStorage.UpdateKeys(ctx, map[string][]byte{secretKeyLicense: dataToStore}); err != nil {
		v.logWarn("failed to save to K8s Secret: %v", err)
	}
}

func formatLastValidated(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.Format(time.RFC3339)
}

func (v *LicenseValidator) logInfo(format string, args ...any) {
	if v.logger != nil {
		v.logger.TypedInfof(logpkg.LogTypeLicensing, format, args...)
	}
}

func (v *LicenseValidator) logWarn(format string, args ...any) {
	if v.logger != nil {
		v.logger.TypedWarnf(logpkg.LogTypeLicensing, format, args...)
	}
}
