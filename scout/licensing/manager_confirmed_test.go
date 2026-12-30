// manager_confirmed_test.go covers IsConfirmedCertificate — the manager's answer to "did
// this process fetch the certificate the store now holds?".
//
// The answer drives whether the file watcher asks the platform, so both of its comparisons
// are load-bearing and both are easy to get subtly wrong: the license key must take part
// (issue times collide), and the comparison must be an ordering rather than an equality
// (a K8s Secret projection lags its write).
package licensing

import (
	"testing"
	"time"
)

func confirmedTestManager(t *testing.T) *LicenseManager {
	t.Helper()
	return NewLicenseManager(t.TempDir()+"/license.lic", ModeStandalone, EncryptionConfig{}, nil)
}

// Nothing fetched, nothing read: the honest answer is "no", and "no" means ASK.
func TestIsConfirmedCertificate_UnknownByDefault(t *testing.T) {
	mgr := confirmedTestManager(t)
	if mgr.IsConfirmedCertificate() {
		t.Error("a manager that has fetched nothing reported a confirmed certificate")
	}
}

func TestIsConfirmedCertificate_OurOwnCertificate(t *testing.T) {
	mgr := confirmedTestManager(t)
	data := activeLicense()
	data.LicenseKey = "key-abc"

	mgr.NoteConfirmed(data)
	mgr.SetProvider(&mockProvider{result: data})
	if err := mgr.ReloadFromBytes([]byte("anything"), nil); err != nil {
		t.Fatalf("ReloadFromBytes: %v", err)
	}

	if !mgr.IsConfirmedCertificate() {
		t.Error("the certificate this process fetched read as foreign")
	}
}

// issuedAt has millisecond resolution, so two certificates can share one. Without the key
// in the comparison, a certificate for someone else's license minted in the same
// millisecond would pass as ours and never be questioned. refusalCovers keys verdicts on
// LicenseKey for exactly this reason.
func TestIsConfirmedCertificate_DifferentKeySameInstant(t *testing.T) {
	mgr := confirmedTestManager(t)
	ours := activeLicense()
	ours.LicenseKey = "key-ours"

	theirs := activeLicense()
	theirs.LicenseKey = "key-theirs"
	theirs.IssuedAt = ours.IssuedAt // the collision

	mgr.NoteConfirmed(ours)
	mgr.SetProvider(&mockProvider{result: theirs})
	if err := mgr.ReloadFromBytes([]byte("anything"), nil); err != nil {
		t.Fatalf("ReloadFromBytes: %v", err)
	}

	if mgr.IsConfirmedCertificate() {
		t.Error("a certificate for a different license key passed as ours on a shared issue time")
	}
}

// In standalone the license file is a projection of the K8s Secret and lags the write by
// however long kubelet takes. An equality test would call our own fresh certificate
// foreign for the length of that lag, and every replica would answer by validating.
//
// Accepting an OLDER certificate as confirmed costs nothing: the offline ceiling measures
// from ITS IssuedAt, so an older one sits closer to invalidation, not further from it.
func TestIsConfirmedCertificate_StaleProjectionCountsAsConfirmed(t *testing.T) {
	mgr := confirmedTestManager(t)
	fresh := activeLicense()
	fresh.LicenseKey = "key-abc"

	stale := activeLicense()
	stale.LicenseKey = "key-abc"
	stale.IssuedAt = fresh.IssuedAt.Add(-10 * time.Minute)

	mgr.NoteConfirmed(fresh)
	mgr.SetProvider(&mockProvider{result: stale})
	if err := mgr.ReloadFromBytes([]byte("anything"), nil); err != nil {
		t.Fatalf("ReloadFromBytes: %v", err)
	}

	if !mgr.IsConfirmedCertificate() {
		t.Error("a lagging Secret projection of our own certificate read as foreign")
	}
}

// A certificate NEWER than anything we fetched cannot have come from us.
func TestIsConfirmedCertificate_NewerThanOursIsForeign(t *testing.T) {
	mgr := confirmedTestManager(t)
	ours := activeLicense()
	ours.LicenseKey = "key-abc"

	newer := activeLicense()
	newer.LicenseKey = "key-abc"
	newer.IssuedAt = ours.IssuedAt.Add(time.Minute)

	mgr.NoteConfirmed(ours)
	mgr.SetProvider(&mockProvider{result: newer})
	if err := mgr.ReloadFromBytes([]byte("anything"), nil); err != nil {
		t.Fatalf("ReloadFromBytes: %v", err)
	}

	if mgr.IsConfirmedCertificate() {
		t.Error("a certificate issued after everything we fetched passed as ours")
	}
}

// The read must be recorded even when the manager DECLINES to adopt the state — which is
// what applyState does while a platform verdict stands. Reading m.current there would
// report the old, confirmed certificate and silence the one question worth asking.
func TestIsConfirmedCertificate_RecordsReadsTheVerdictBlocked(t *testing.T) {
	mgr := confirmedTestManager(t)
	confirmed := activeLicense()
	confirmed.LicenseKey = "key-abc"

	mgr.NoteConfirmed(confirmed)
	mgr.ForceStateWithMessage(confirmed, StateInvalid, refusalMsg)

	swapped := activeLicense()
	swapped.LicenseKey = "key-abc"
	swapped.IssuedAt = confirmed.IssuedAt.Add(time.Minute)
	mgr.SetProvider(&mockProvider{result: swapped})
	if err := mgr.ReloadFromBytes([]byte("anything"), nil); err != nil {
		t.Fatalf("ReloadFromBytes: %v", err)
	}

	if got := mgr.Data(); got == nil || !got.IssuedAt.Equal(confirmed.IssuedAt) {
		t.Fatal("precondition: the refusal guard did not block the write, so the test proves nothing")
	}
	if mgr.IsConfirmedCertificate() {
		t.Error("a swapped-in certificate read as confirmed because m.current still held the old one")
	}
}
