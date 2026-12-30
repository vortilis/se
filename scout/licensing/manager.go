// manager.go provides LicenseManager -- the main entry point for license verification.
// Thread-safe (RWMutex), supports Load/Reload with a shared parse pipeline and state
// change callbacks. Reads fail CLOSED: a license that cannot be read or cannot be trusted
// is StateInvalid, not "keep whatever we believed last time".
package licensing

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"sync"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/fingerprint"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

const (
	// licenseReadAttempts / licenseReadBackoff bound how long an unreadable license file
	// is given to become readable again before it counts as a verdict. Sub-second by
	// design — see loadWithRetry.
	licenseReadAttempts = 3
	licenseReadBackoff  = 150 * time.Millisecond

	// licenseUnreadableReason is what the user is told when the file itself is the
	// problem. Without it "Invalid" is indistinguishable from a revoked license.
	licenseUnreadableReason = "The license could not be read or verified. Enter it again to restore it."

	// graceCeilingReason explains a license that lapsed because the platform has not been
	// reachable, as opposed to one the platform refused. The distinction matters to the
	// user: the fix is a working connection, not a support ticket.
	graceCeilingReason = "This license has not been confirmed for too long. " +
		"It comes back once the hub can reach the licensing service."

	// otherHubReason: the certificate is another hub's — its Secret was copied, or this hub
	// moved to another cluster or namespace.
	otherHubReason = "This license is active on another hub. Get a free key for this one, or write to support@vortilis.com to move the license here."
)

// defaultOfflineGraceDays mirrors licensingconfig.DefaultOfflineGraceDays. The manager
// carries its own copy so that a caller who never wires the setter still gets a CEILING
// rather than none: "unconfigured" must not silently mean "unbounded".
const defaultOfflineGraceDays = 14

// truncate returns the first n characters of s, or s if shorter.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// LicenseManager manages license state from a license file.
// Thread-safe for concurrent access.
type LicenseManager struct {
	filePath   string
	logger     *logpkg.Logger
	encryption EncryptionConfig // AES-256-GCM settings
	provider   LicenseParser    // license parser (nil → parse returns an error)

	fpProvider fingerprint.FingerprintProvider // fingerprint source (nil = no identity, outside a cluster)

	// now is the clock, swappable in tests. applyState enforces the offline-grace ceiling
	// and its boundary is worth testing exactly; without an injection point those tests
	// would have to age the certificate instead, taking a path production never takes.
	now func() time.Time

	mu sync.RWMutex
	// offlineGraceDays bounds how long entitlement survives without the platform
	// confirming it. Defaults to defaultOfflineGraceDays; SetOfflineGraceDays overrides.
	offlineGraceDays int
	mode             OperatingMode // guarded by mu
	current          *LicenseData
	state            LicenseState
	// statusMessage is the licensing platform's own wording for the current verdict,
	// forwarded verbatim to LicenseStatus.status_message. Empty means "no verdict to
	// explain"; see applyState for the lifecycle.
	statusMessage string
	// platformRefused records that the PLATFORM rejected this license, as opposed to
	// the certificate having lapsed on its own. It is what stops the expiry ticker from
	// handing entitlement back: RecomputeState derives state from the certificate and
	// the wall clock alone, and a certificate revoked at the platform is still a
	// perfectly valid document until its own expiry — often a year out, so the
	// next tick would undo the refusal. Cleared only by an authority that can
	// assert the refusal no longer holds (see ClearStatusMessage).
	platformRefused bool
	// refusedKey is the license key the refusal is about (see refusalCovers). Kept apart from
	// `current`, which a failed read or an unreadable identity clears while the refusal stands.
	refusedKey string
	// refusedWith is the platform's text of the refusal, to say again after a local reason, such
	// as a Secret that could not be read, took its place in statusMessage.
	refusedWith string

	// identityPending is a license that could not be checked because the cluster's identity
	// was unreadable (hwid.go). RecomputeState retries it on every tick until the read
	// succeeds — nothing else would re-read a license whose file did not change.
	identityPending *LicenseData

	// lastConfirmed{Key,Anchor} identify the certificate the PLATFORM most recently handed
	// us and whose signature we verified.
	//
	// NOT persisted, and that is deliberate rather than incidental: a stored copy would be
	// a second grace anchor living outside the signature, in a file anyone could delete.
	// In-memory is enough because the only consumer — the file
	// watcher — runs in this process, and losing it on restart costs one extra validation.
	lastConfirmedKey    string
	lastConfirmedAnchor time.Time
	// confirmations counts those certificates: one more since a check came due means the
	// platform has said yes in this process meanwhile (LicenseValidator.confirmedSince).
	confirmations int64
	// confirmedAt is when the last of them came, by this machine's clock (LastConfirmed).
	confirmedAt time.Time

	// lastRead{Key,Anchor} identify the certificate most recently PARSED from the store,
	// whether or not the manager went on to adopt its state.
	//
	// Reading what was parsed rather than what was applied is load-bearing. Under a
	// standing verdict applyState returns without touching m.current, so a swapped-in file
	// would leave m.current holding the old, confirmed certificate — and the watcher would
	// conclude nothing needed checking in precisely the situation where asking the platform
	// matters most.
	lastReadKey    string
	lastReadAnchor time.Time

	// installing serializes what replaces the hub's license in the store and here: an
	// administrator's install or removal, and the validator applying the platform's answer
	// (LockInstall). Taken before mu, never under it.
	installing sync.Mutex

	callbacks []StateChangeCallback
	// replaced are called when a different certificate is read while a refusal stands.
	replaced []func()
}

// NewLicenseManager creates a new LicenseManager.
// Call Load() to read and verify the license file. Signature verification lives
// entirely in the LicenseParser provider (SetProvider), so the manager holds no
// verify key of its own.
func NewLicenseManager(filePath string, mode OperatingMode, enc EncryptionConfig, log *logpkg.Logger) *LicenseManager {
	return &LicenseManager{
		filePath:         filePath,
		mode:             mode,
		encryption:       enc,
		logger:           log,
		state:            StateNoLicense,
		offlineGraceDays: defaultOfflineGraceDays,
		now:              time.Now,
	}
}

// SetOfflineGraceDays overrides how long entitlement survives without the platform
// confirming it. It is an OVERRIDE, not a switch: a manager that never sees this call keeps
// defaultOfflineGraceDays, because "nobody wired the config" must not resolve to "no
// ceiling". Values <= 0 are ignored for the same reason — otherwise a single environment
// variable would disable the bound entirely.
//
// MUST be called before Load(). The ceiling is enforced on every state write, so a license
// already loaded under the default would be judged by it.
func (m *LicenseManager) SetOfflineGraceDays(days int) {
	if days <= 0 {
		return
	}
	m.mu.Lock()
	m.offlineGraceDays = days
	m.mu.Unlock()
}

// SetProvider configures the license parser. It MUST be set before Load(): the
// parse pipeline delegates to provider.Parse and errors out when no provider is
// configured.
// Thread-safe but typically called during initialization only
// (before concurrent access begins).
func (m *LicenseManager) SetProvider(p LicenseParser) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.provider = p
}

// SetFingerprintProvider configures the fingerprint source.
// Without one there is no identity (outside a cluster).
// Call before Load(). Thread-safe but typically called during initialization.
func (m *LicenseManager) SetFingerprintProvider(p fingerprint.FingerprintProvider) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fpProvider = p
}

// FingerprintProvider returns the configured fingerprint provider. Thread-safe.
func (m *LicenseManager) FingerprintProvider() fingerprint.FingerprintProvider {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.fpProvider
}

// Provider returns the provider name of the current license, or empty string.
func (m *LicenseManager) Provider() Provider {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.current == nil {
		return ""
	}
	return m.current.Provider
}

// FilePath returns the current license file path. Thread-safe.
func (m *LicenseManager) FilePath() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.filePath
}

// SetFilePath changes the license file path and triggers a reload.
// Used after Activate to point manager at the newly saved license file.
// Thread-safe but typically called during initialization or activation only.
func (m *LicenseManager) SetFilePath(path string) error {
	m.mu.Lock()
	m.filePath = path
	m.mu.Unlock()
	return m.loadAndUpdate()
}

// Load reads and verifies the license file, updating the license state.
//
// Missing file -> StateNoLicense (not an error): a machine with no license is a normal
// machine. Unreadable or untrusted file -> StateInvalid, whatever was believed before
// (handleParseError).
func (m *LicenseManager) Load() error {
	return m.loadAndUpdate()
}

// Reload re-reads the license file. Called by LicenseWatcher on file changes.
// Same behavior as Load: a file that cannot be read or trusted means StateInvalid.
func (m *LicenseManager) Reload() error {
	return m.loadAndUpdate()
}

// State returns the current license state. Thread-safe.
func (m *LicenseManager) State() LicenseState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.state
}

// Data returns the current license data, or nil if no license is loaded. Thread-safe.
func (m *LicenseManager) Data() *LicenseData {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.current
}

// LockInstall takes the turn to replace the hub's license, in the store and here; unlock ends
// it. A request to the platform takes up to its timeout, and the license it was about may be
// replaced meanwhile: whoever acts on the answer takes the turn first and then asks Holds.
func (m *LicenseManager) LockInstall() (unlock func()) {
	m.installing.Lock()
	return m.installing.Unlock
}

// Holds reports whether data, as Data returned it, is still the license held: the same key
// under the same certificate.
func (m *LicenseManager) Holds(data *LicenseData) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return data != nil && m.current != nil &&
		m.current.LicenseKey == data.LicenseKey && m.current.IssuedAt.Equal(data.IssuedAt)
}

// RecomputeState recomputes the current license state against wall-clock time
// (or an explicit time, for tests) and applies the result via updateState.
// Idempotent: a no-op if the state has not transitioned (updateState short-
// circuits OnStateChange callbacks when oldState == newState).
//
// Use cases:
//   - App-level expiry-tick goroutine: a license that ends by time changes no
//     file, and one parked for an unreadable identity gets its retry here.
//
// Concurrency: thread-safe. The nil-data early-return is mandatory because
// computeState dereferences data without a nil-check — passing nil here would
// panic. The guard also documents the "no license loaded yet" lifecycle: tick
// fires before Load() completes.
//
// Documented logical race window: if a concurrent Reload() interleaves
// between the m.current snapshot below and updateState's lock acquisition,
// the newer Reload's data wins (last-write on m.current, m.state). Both
// writes are independently correct; no data race (race detector clean).
// Not worth fixing via extended locking — the race is benign and Reload is
// rare relative to ticks.
func (m *LicenseManager) RecomputeState(now ...time.Time) {
	t := time.Now()
	if len(now) > 0 {
		t = now[0]
	}
	m.mu.RLock()
	data := m.current
	pending := m.identityPending
	m.mu.RUnlock()
	if data == nil {
		// A license parked by an unreadable cluster identity gets another try.
		if pending != nil && m.verifyOwner(pending) && m.stillParked(pending) {
			m.updateState(pending, computeState(pending, t))
		}
		return // no license loaded → nothing to recompute (also avoids computeState nil-deref panic)
	}
	// The clock cannot overrule the platform — but that rule is NOT enforced here. It
	// lives in applyState, the single writer, so the file-reload path obeys it too.
	m.updateState(data, computeState(data, t))
}

// stillParked reports that nothing replaced the parked license while its identity was read: a
// license removed meanwhile must not come back.
func (m *LicenseManager) stillParked(data *LicenseData) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.identityPending == data
}

// grantsAccess reports whether a state keeps the license's seats. It is the state set of
// IsActive, and it must be: anything IsActive admits is access, StateExpired (the days
// after the last one) included.
//
// A free function, not the method, and that is load-bearing: applyState consults it while
// HOLDING the write lock, whereas IsActive reaches the state through State(), which takes
// the read lock. sync.RWMutex is not reentrant, so the method form would deadlock.
func grantsAccess(s LicenseState) bool {
	return s == StateActive || s == StateExpiringSoon || s == StateExpired
}

// refusalCovers reports whether the standing refusal is about `incoming`. Called under m.mu.
//
// A verdict is about ONE license. A certificate carrying a different key has never been
// judged, so pinning it would refuse a license the platform never refused.
//
// Two empty keys compare equal on purpose — keyless certificates are all the same
// license, so a refusal about one governs the next.
func (m *LicenseManager) refusalCovers(incoming *LicenseData) bool {
	return m.platformRefused && incoming != nil && incoming.LicenseKey == m.refusedKey
}

// IsActive returns true while the license is in force, the 14 days after its end
// (StateExpired) included.
func (m *LicenseManager) IsActive() bool { return grantsAccess(m.State()) }

// EntitledSeats returns the seats of a license in force; entitled is false when it is not in
// force or nothing is loaded. State and data are read under one lock: read apart, a license
// that ends in between would give a stale number, or the zero of a cleared certificate, which
// means "unlimited".
func (m *LicenseManager) EntitledSeats() (seats int, entitled bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.current == nil || !grantsAccess(m.state) {
		return 0, false
	}
	return m.current.seats(), true
}

// Plan returns the current license plan, or PlanNone if no license.
func (m *LicenseManager) Plan() Plan {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.current == nil {
		return PlanNone
	}
	return m.current.Plan
}

// Mode returns the operating mode. Thread-safe.
func (m *LicenseManager) Mode() OperatingMode {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.mode
}

// GraceDaysRemaining returns for how many more days an ended license keeps its seats, a begun
// day counted whole: until endedGrace is over or, for a hub out of contact, until the offline
// ceiling, whichever comes first. Returns 0 when state is not StateExpired or no license data is
// loaded.
func (m *LicenseManager) GraceDaysRemaining() int {
	m.mu.RLock()
	data := m.current
	state := m.state
	offlineDays := m.offlineGraceDays
	now := m.now()
	m.mu.RUnlock()

	if state != StateExpired || data == nil {
		return 0
	}
	end := data.Expiry.Add(endedGrace)
	if data.TTL != 0 {
		if ceiling := data.IssuedAt.Add(graceWindow(offlineDays)); ceiling.Before(end) {
			end = ceiling
		}
	}
	return max(0, int(math.Ceil(end.Sub(now).Hours()/24)))
}

// OnStateChange registers a callback that fires when the license state changes.
// Callbacks are invoked outside the lock to prevent deadlocks.
func (m *LicenseManager) OnStateChange(cb StateChangeCallback) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.callbacks = append(m.callbacks, cb)
}

// OnCertificateReplaced registers a callback for a different certificate being read while the
// platform's refusal stands: someone entered a key, on this replica or another. The refusal
// may be over, and only asking the platform tells. Like OnStateChange: no unsubscribe, called
// outside the lock.
func (m *LicenseManager) OnCertificateReplaced(cb func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.replaced = append(m.replaced, cb)
}

// ForceState sets the license state directly, bypassing file reload.
// data parameter controls whether license data is preserved (validator) or cleared (deactivate).
// Fires state change callbacks if state actually changed.
func (m *LicenseManager) ForceState(data *LicenseData, newState LicenseState) {
	m.updateState(data, newState)
}

// ForceStateWithMessage is ForceState plus the platform's own explanation of the
// verdict, surfaced verbatim in LicenseStatus.status_message.
//
// It exists because the state alone cannot say "this license is active on another
// hub" — it says "invalid", and the user opens a ticket. The
// message and the state are written together (see applyState) so no reader can pair
// a new state with the previous verdict's text.
func (m *LicenseManager) ForceStateWithMessage(data *LicenseData, newState LicenseState, msg string) {
	m.applyState(data, newState, &msg, true)
}

// ForceOutOfContact ends the license for lack of contact with the platform and says so. A
// refusal that stands keeps its own words: it is the more specific explanation.
func (m *LicenseManager) ForceOutOfContact(data *LicenseData) {
	if m.PlatformRefused() {
		m.applyState(data, StateInvalid, nil, false)
		return
	}
	reason := graceCeilingReason
	m.applyState(data, StateInvalid, &reason, false)
}

// ClearStatusMessage drops a verdict whose condition has demonstrably passed — the
// caller is asserting that, not guessing. The one place that can assert it is a
// successful online validation (see LicenseValidator).
func (m *LicenseManager) ClearStatusMessage() {
	m.mu.Lock()
	m.statusMessage = ""
	// The refusal goes with its explanation: the caller has asserted the condition
	// passed, so the expiry ticker may resume deriving state from the certificate.
	m.platformRefused = false
	m.mu.Unlock()
}

// StatusMessage returns the platform's explanation of the current state, or "".
func (m *LicenseManager) StatusMessage() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.statusMessage
}

// PlatformRefused reports whether a verdict handed down by the platform is currently
// standing.
//
// It exists so that the re-validation cadence can key on the CAUSE rather than on the
// state that cause produces. The two coincide today only because applyState refuses to
// hand entitlement back while a verdict stands; keying on the state would make the fast
// retry depend on that invariant holding forever, and the failure mode is silent — checks
// merely become rarer.
func (m *LicenseManager) PlatformRefused() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.platformRefused
}

// NoteConfirmed records that this certificate came from a platform success we verified.
//
// Callers MUST invoke it after VerifyCertificate and BEFORE persisting the certificate.
// The order matters: the file watcher decides whether a certificate needs checking by
// comparing it against this anchor, so recording it after the write leaves a window in
// which our own fresh certificate looks foreign and earns a redundant round-trip.
func (m *LicenseManager) NoteConfirmed(data *LicenseData) {
	if data == nil {
		return
	}
	m.mu.Lock()
	m.lastConfirmedKey, m.lastConfirmedAnchor = data.LicenseKey, data.IssuedAt
	m.confirmations++
	m.confirmedAt = m.now()
	m.mu.Unlock()
}

// LastConfirmed is when the platform last said yes to this key in this process; zero if it has
// not. Not the certificate's own issue time: another replica's certificate, read from the
// Secret, says when the platform answered that replica.
func (m *LicenseManager) LastConfirmed(key string) time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.lastConfirmedKey != key {
		return time.Time{}
	}
	return m.confirmedAt
}

// Confirmations is how many times the platform has said yes in this process (NoteConfirmed).
func (m *LicenseManager) Confirmations() int64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.confirmations
}

// IsConfirmedCertificate reports whether the certificate last read from the store is one
// the platform gave us in this process.
//
// A false answer means it arrived by some other route — an activation on another replica,
// a restore from backup, someone editing the file — and is a reason to ASK the platform,
// never a reason to refuse on its own. Finding a signature valid says only that the
// certificate was genuine ONCE, and an old certificate of this very hub is genuine.
//
// The key is compared as well as the anchor. issuedAt has millisecond resolution, so a
// certificate for a DIFFERENT license key minted in the same millisecond would otherwise
// pass as ours; refusalCovers keys verdicts on LicenseKey for the same reason.
//
// "Not newer than confirmed" rather than "equal": in standalone the license file is a
// projection of the K8s Secret and lags the write by however long kubelet takes, so
// equality would call our own fresh certificate foreign for the length of that lag.
// Accepting an OLDER certificate as confirmed costs nothing — the offline ceiling measures
// from ITS IssuedAt, so an older one sits closer to invalidation, not further from it.
func (m *LicenseManager) IsConfirmedCertificate() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.lastConfirmedAnchor.IsZero() || m.lastReadAnchor.IsZero() {
		return false
	}
	return m.lastReadKey == m.lastConfirmedKey && !m.lastReadAnchor.After(m.lastConfirmedAnchor)
}

// ReloadFromBytes parses license data from memory (no disk I/O).
// Called by SecretWatcher when Watch event delivers Secret data directly.
// rawData may be encrypted (AES-256-GCM) — if encryption is enabled and salt
// is provided, decrypts in-memory before parsing. A payload that does not decrypt is
// refused.
// nil or empty rawData -> StateNoLicense (Secret deleted or empty).
func (m *LicenseManager) ReloadFromBytes(rawData, salt []byte) error {
	if len(rawData) == 0 {
		m.updateState(nil, StateNoLicense)
		return nil
	}

	// Snapshot mode and encryption config under RLock (same as loadAndUpdate)
	m.mu.RLock()
	mode := m.mode
	enc := m.encryption
	m.mu.RUnlock()

	// Decrypt if encryption enabled and salt provided. No plaintext fallback — same
	// reasoning as loadFromDisk: a payload that will not decrypt is one we do not trust.
	pemData := rawData
	if enc.Enabled && len(salt) > 0 {
		decrypted, decErr := decryptWithSalt(rawData, salt)
		if decErr != nil {
			return m.handleParseError(fmt.Errorf("decrypt from bytes: %w", decErr), "reload from bytes")
		}
		pemData = decrypted
	}

	// Parse PEM using the configured provider.
	if m.provider == nil {
		return m.handleParseError(fmt.Errorf("no license parser configured"), "reload from bytes")
	}
	data, err := m.provider.Parse(pemData)
	if err != nil {
		return m.handleParseError(err, "reload from bytes")
	}

	return m.validateAndApply(data, mode)
}

// loadAndUpdate is the shared pipeline for Load and Reload.
// Snapshots filePath and mode under RLock before I/O to prevent data races
// with a concurrent SetFilePath.
func (m *LicenseManager) loadAndUpdate() error {
	// Snapshot mutable fields under RLock before performing I/O
	m.mu.RLock()
	filePath := m.filePath
	mode := m.mode
	m.mu.RUnlock()

	data, err := m.loadWithRetry(filePath)
	if err != nil {
		// Missing file -> StateNoLicense
		if errors.Is(err, os.ErrNotExist) {
			m.updateState(nil, StateNoLicense)
			return nil
		}

		return m.handleParseError(err, "reload")
	}

	return m.validateAndApply(data, mode)
}

// loadWithRetry reads the license, absorbing the brief failures that honest machines
// really produce before treating unreadability as a verdict.
//
// Failing closed on the first EACCES would drop good licenses on races nobody controls:
// antivirus software holds a file open across a write on Windows, a projected K8s Secret
// swaps its symlink under the reader, a backup agent locks it for a moment. All of those
// clear in well under a second, which is why the whole ladder is sub-second — this runs on
// the watcher goroutine, and blocking it for tens of seconds to be generous would trade
// one problem for another.
//
// Only I/O failures are retried. A missing file is an ANSWER (no license), and content we
// read but could not trust is a verdict on the content — repeating either changes nothing.
func (m *LicenseManager) loadWithRetry(filePath string) (*LicenseData, error) {
	var lastErr error
	for attempt := range licenseReadAttempts {
		data, err := m.loadFromDisk(filePath)
		if err == nil {
			return data, nil
		}
		lastErr = err
		if errors.Is(err, os.ErrNotExist) || !isFileAccessError(err) {
			return nil, err
		}
		if attempt < licenseReadAttempts-1 {
			time.Sleep(licenseReadBackoff * time.Duration(attempt+1))
		}
	}
	return nil, lastErr
}

// isFileAccessError reports whether the failure came from the I/O layer rather than from
// the contents.
//
// os.ReadFile wraps every syscall failure in *fs.PathError — EACCES, EIO, EBUSY, and the
// Windows sharing violation an antivirus produces. Parse, decrypt and emptiness errors are
// built with fmt.Errorf/errors.New and carry no PathError, so the type is a clean divide
// between "could not get the bytes" and "got bytes that are no good".
func isFileAccessError(err error) bool {
	var pathErr *fs.PathError
	return errors.As(err, &pathErr)
}

// validateAndApply runs the shared post-parse validation pipeline:
// plan-mode compatibility, fingerprint verification, computeState, and updateState.
// Used by both loadAndUpdate (file-based) and ReloadFromBytes (in-memory).
func (m *LicenseManager) validateAndApply(data *LicenseData, mode OperatingMode) error {
	// Recorded before any of the early exits below, so it reflects what the store HOLDS
	// rather than what this manager chose to do about it. IsConfirmedCertificate reads it
	// precisely because applyState may decline the write (a standing verdict), and the
	// question the watcher asks is about the file, not about our reaction to it.
	m.mu.Lock()
	if m.platformRefused && (m.lastReadKey != data.LicenseKey || !m.lastReadAnchor.Equal(data.IssuedAt)) {
		// After the state is written, so a listener sees the license it is told about.
		defer runAll(append([]func(){}, m.replaced...))
	}
	m.lastReadKey, m.lastReadAnchor = data.LicenseKey, data.IssuedAt
	m.mu.Unlock()

	// Check plan-mode compatibility
	if !IsPlanCompatibleWithMode(data.Plan, mode) {
		if m.logger != nil {
			m.logger.TypedWarnf(logpkg.LogTypeLicensing,
				"plan %q incompatible with mode %q, treating as no-license", data.Plan, mode)
		}
		m.updateState(nil, StateNoLicense)
		return nil
	}

	if !m.verifyOwner(data) {
		return nil
	}

	newState := computeState(data, time.Now())
	m.updateState(data, newState)
	return nil
}

// runAll calls every fn.
func runAll(fns []func()) {
	for _, fn := range fns {
		fn()
	}
}

// verifyOwner checks that the license belongs to this hub, returning false when it has
// already transitioned the manager to StateInvalid.
//
// Air-gapped (TTL == 0) has no online path and no fingerprint vector; it is bound to the HWID
// it was issued for instead (hwid.go).
func (m *LicenseManager) verifyOwner(data *LicenseData) bool {
	if data.TTL == 0 {
		return m.verifyHWID(data)
	}
	return m.verifyIdentity(data)
}

// verifyIdentity is verifyOwner for an online license.
//
// Two outcomes invalidate: the hub's identity could not be read, even after a retry, and the
// certificate names another hub. The first parks the license (parkUnidentified), so a passing
// API-server error does not leave a licensed hub on the free seats until its next restart.
func (m *LicenseManager) verifyIdentity(data *LicenseData) bool {
	m.mu.RLock()
	fpp := m.fpProvider
	m.mu.RUnlock()

	ctx, cancel := context.WithTimeout(context.Background(), identityReadTimeout)
	defer cancel()
	local, err := getVectorWithRetry(ctx, fpp)
	if err == nil && !local.IsIdentity() {
		err = fingerprint.ErrNoIdentity
	}
	if err != nil {
		m.logIdentityFailure("hub identity unavailable, treating license as invalid until it can be read: %v", err)
		m.parkUnidentified(data)
		return false
	}

	// A certificate from a DIFFERENT schema version means "re-enrollment needed", not
	// "another hub": its hash is not comparable with ours at all. Judging it would drop
	// every installed license the first time FPVersion is bumped.
	if data.FPVector.Version != fingerprint.FPVersion {
		return true
	}

	// One that names no cluster is not this hub's either: the platform signs none.
	if data.FPVector.Signals[fingerprint.SigClusterUID] != local.Signals[fingerprint.SigClusterUID] {
		m.logIdentityFailure("license fingerprint mismatch (local=%s...), treating as invalid",
			truncate(local.DisplayID(), 12))
		reason := otherHubReason
		m.applyState(nil, StateInvalid, &reason, false)
		return false
	}
	return true
}

// logIdentityFailure emits the warning that tells an operator WHY a license went
// invalid. With no reason field on the wire, this line is the only diagnostic path.
func (m *LicenseManager) logIdentityFailure(format string, args ...any) {
	if m.logger != nil {
		m.logger.TypedWarnf(logpkg.LogTypeLicensing, format, args...)
	}
}

// handleParseError turns a license we could not read, or could not trust, into
// StateInvalid — regardless of what was believed a moment ago.
//
// Genuine transients — an antivirus holding the file mid-write, a K8s Secret symlink
// swapping — are absorbed by loadWithRetry BEFORE reaching here, so an error at this point
// has already persisted. Recovery needs no special path: nothing is pinned (this is not a
// platform verdict), so the next successful read recomputes the state normally.
func (m *LicenseManager) handleParseError(err error, source string) error {
	if m.logger != nil {
		m.logger.TypedWarnf(logpkg.LogTypeLicensing, "%s failed, invalidating: %v", source, err)
	}
	reason := licenseUnreadableReason
	m.applyState(nil, StateInvalid, &reason, false)
	return err
}

// loadFromDisk reads, optionally decrypts, and parses the license file.
// filePath is passed as parameter (snapshotted by caller under RLock) to avoid
// data races with concurrent SetFilePath calls.
func (m *LicenseManager) loadFromDisk(filePath string) (*LicenseData, error) {
	rawData, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}

	if len(rawData) == 0 {
		return nil, errors.New("license file is empty")
	}

	pemData := rawData
	if m.encryption.Enabled {
		// A file that will not decrypt is one we do not trust.
		decrypted, decErr := runDecryptPipeline(rawData, m.encryption, filePath)
		if decErr != nil {
			return nil, fmt.Errorf("decrypt license file: %w", decErr)
		}
		pemData = decrypted
	}

	// Parse via the configured provider.
	if m.provider == nil {
		return nil, fmt.Errorf("no license parser configured")
	}
	return m.provider.Parse(pemData)
}

// VerifyCertificate parses and signature-checks a certificate WITHOUT touching any state.
//
// It exists so that a caller can establish a certificate is genuine BEFORE acting on the
// claim that it is: before it drops a standing verdict or moves the offline-grace anchor.
//
// Takes plaintext PEM, as the platform returns it; on-disk decryption belongs to
// loadFromDisk. A method rather than a free function because the parser — and with it the
// public key — is the manager's.
func (m *LicenseManager) VerifyCertificate(pemData []byte) (*LicenseData, error) {
	if len(pemData) == 0 {
		return nil, fmt.Errorf("empty certificate")
	}
	m.mu.RLock()
	provider := m.provider
	m.mu.RUnlock()
	if provider == nil {
		return nil, fmt.Errorf("no license parser configured")
	}
	return provider.Parse(pemData)
}

// updateState writes m.current and m.state unconditionally and LEAVES the status
// message untouched — it means "the state moved, I have nothing to say about why".
//
// The unconditional writes are no-ops on the visible state (same value re-assigned)
// and matter only for callsites that need a write barrier — RecomputeState relies on
// this idempotency for tick-driven re-evaluation.
func (m *LicenseManager) updateState(data *LicenseData, newState LicenseState) {
	m.applyState(data, newState, nil, false)
}

// applyState is the single writer for (current, state, statusMessage). It fires
// OnStateChange callbacks ONLY when oldState != newState, outside the lock, to avoid
// deadlocks in callback registration paths.
//
// msg == nil means "leave the message alone", and that default is load-bearing:
// RecomputeState re-applies the SAME data against the wall clock on a ticker
// (hub/license_lifecycle.go), so clearing here would erase the platform's explanation
// within one tick of it being set.
// A non-nil msg is written in this same critical section as the state, so no reader
// can observe a new state paired with the previous verdict's text.
func (m *LicenseManager) applyState(data *LicenseData, newState LicenseState, msg *string, verdict bool) {
	m.mu.Lock()
	// Whatever is written now, a license parked earlier is no longer the one to retry
	// (parkUnidentified sets it after its own write).
	m.identityPending = nil

	// A refusal outranks any state derived from the certificate and the clock. TWO
	// writers produce such a state — the expiry tick and the file reload — and both would
	// otherwise hand entitlement straight back, because computeState reads the DOCUMENT,
	// and a license revoked at the platform stays a valid document until its own expiry,
	// frequently a year away.
	//
	// The guard lives here, at the single writer, rather than at each producer, so a new
	// producer cannot miss it.
	//
	// Three ways past, each deliberate:
	//   - msg != nil — the platform is speaking NOW, and it outranks the previous verdict;
	//   - a state that grants nothing still applies — degradations must never be blocked,
	//     since a certificate that lapses while refused really has got worse;
	//   - a different license key was never judged by this verdict (see refusalCovers), which
	//     is over with the license it was about.
	if msg == nil && grantsAccess(newState) {
		if m.refusalCovers(data) {
			// A read that failed meanwhile left nothing to ask the platform about, and only
			// its answer ends the refusal.
			if m.current == nil {
				m.current = data
			}
			m.statusMessage = m.refusedWith
			m.mu.Unlock()
			return
		}
		m.platformRefused, m.refusedKey = false, ""
	}

	// …and neither may the clock outrun the last time the platform confirmed anything.
	//
	// The ceiling belongs HERE, at the single writer: enforced on every write, it depends on
	// no online check having run. The one-minute expiry tick is enough to carry a hub over
	// the boundary, and a cold start with a stale certificate is judged before it ever
	// grants anything.
	//
	// A refusal outranks this too: if one already stands, its wording is the more specific
	// explanation and must not be overwritten by ours.
	ceilingHit := msg == nil && grantsAccess(newState) &&
		offlineCeilingExceeded(data, m.offlineGraceDays, m.now())
	if ceilingHit {
		newState = StateInvalid
	}

	oldState := m.state
	m.current = data
	m.state = newState
	m.applyStatusMessage(msg, newState, ceilingHit, verdict)
	if msg != nil && verdict {
		m.refusedKey, m.refusedWith = "", *msg
		if data != nil {
			m.refusedKey = data.LicenseKey
		}
	}
	callbacks := make([]StateChangeCallback, len(m.callbacks))
	copy(callbacks, m.callbacks)
	m.mu.Unlock()

	if oldState != newState {
		for _, cb := range callbacks {
			cb(oldState, newState)
		}
	}
}

// applyStatusMessage updates message/refusal state while applyState holds m.mu.
func (m *LicenseManager) applyStatusMessage(msg *string, newState LicenseState, ceilingHit, verdict bool) {
	switch {
	case msg != nil:
		m.statusMessage = *msg
		// Two kinds of message share this field, and only one of them outranks the
		// clock. A platform VERDICT does: it must survive until an authority says the
		// condition passed, so the flag and the text are recorded in the same critical
		// section and no reader can see one without the other. A LOCAL reason — "the
		// file cannot be read" — does not: we are explaining ourselves, not relaying a
		// judgment, and the next successful read is free to move on.
		//
		// A local reason never CLEARS the flag either: a standing refusal must not be
		// launderable by making the license file briefly unreadable.
		if verdict {
			m.platformRefused = true
		}
	case newState == StateNoLicense:
		m.platformRefused = false
		// Nothing left to explain. Catching it here covers every route to
		// NoLicense — deactivate, an emptied K8s Secret, ReloadFromBytes(nil) —
		// instead of relying on each call site to remember.
		m.statusMessage = ""
	case ceilingHit && !m.platformRefused:
		// Our own explanation for a license that lapsed from lack of contact. Skipped
		// while a refusal stands: the platform's wording is the more specific one, and it
		// is still the reason the user cannot work.
		m.statusMessage = graceCeilingReason
	case !m.platformRefused:
		// An ordinary state write with no platform verdict standing: whatever text is
		// here was ours, it explained the state being replaced, and it dies with it.
		// Without this the card would carry "cannot read the license file" underneath a
		// perfectly healthy Active.
		m.statusMessage = ""
	}
}
