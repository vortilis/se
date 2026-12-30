// validator_unanswered_test.go covers a check that got neither a yes nor a refusal:
// it is repeated at a growing pause instead of a whole interval later, the
// license stays in force meanwhile, and the first answer returns the loop to its ordinary pace.
// Also that nothing but a yes in this very process puts the next check off. The loops run on
// synctest's clock, so the days between the checks are real days to them.
package licensing

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"k8s.io/client-go/kubernetes/fake"

	"vortilis.com/vorpilot/internal/enterprise/fingerprint"
)

var (
	errOffline = errors.New("i/o timeout")
	errRevoked = &PermanentError{StatusCode: 404, Code: codeInvalidKey, Message: "License is not active"}
)

// clockedPlatform answers a validation with answer(n), n counting from 1, and remembers how
// long after its creation each request came. A nil error is a yes: the license held, signed anew.
type clockedPlatform struct {
	mockOnlineProvider
	born   time.Time
	key    string
	answer func(n int) error

	mu    sync.Mutex
	asked []time.Duration
}

func (p *clockedPlatform) Validate(context.Context, string, fingerprint.Vector, *fingerprint.Vector) (PlatformResult, error) {
	p.mu.Lock()
	p.asked = append(p.asked, time.Since(p.born))
	n, key := len(p.asked), p.key
	p.mu.Unlock()
	return PlatformResult{PEM: []byte(key)}, p.answer(n)
}

func (p *clockedPlatform) requests() []time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.asked)
}

// signedNow parses any bytes to a license with that key, confirmed at this very moment.
type signedNow struct{}

func (signedNow) Parse(pem []byte) (*LicenseData, error) {
	return seatedLicense(string(pem), 50, time.Now()), nil
}

// process is one process of a hub: its manager, holding a license confirmed a day ago, and one
// validator over it.
type process struct {
	*LicenseValidator
	mgr      *LicenseManager
	platform *clockedPlatform
}

// newProcess builds the leader's writing validator, or with readOnly the observer of the other
// replicas, of scout-kube-proxy and of scout-pf.
func newProcess(t *testing.T, readOnly bool, answer func(n int) error) process {
	t.Helper()
	mgr := newManagerWithFP("/nonexistent", ModeStandalone)
	mgr.SetProvider(signedNow{})
	mgr.SetOfflineGraceDays(14)
	mgr.ForceState(seatedLicense("key", 50, daysAgo(1)), StateActive)
	platform := &clockedPlatform{born: time.Now(), key: "key", answer: answer}
	var store LicenseSecretStorage
	if !readOnly {
		store = NewK8sSecretStorage(fake.NewSimpleClientset(), "ns", nil)
	}
	v := validatorOf(t, mgr, platform, store, EncryptionConfig{})
	v.config.ReadOnly = readOnly
	return process{v, mgr, platform}
}

// run starts the loop until the test ends.
func (p process) run(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	go p.Start(ctx)
	t.Cleanup(func() { cancel(); p.Stop() })
	synctest.Wait()
}

// after lets d pass and the loop finish what it does by then.
func after(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

func (p process) wantRequests(t *testing.T, want ...time.Duration) {
	t.Helper()
	if got := p.platform.requests(); !slices.Equal(got, want) {
		t.Fatalf("the platform was asked at %v, want %v", got, want)
	}
}

func inTurn(answers ...error) func(int) error {
	return func(n int) error { return answers[min(n, len(answers))-1] }
}

// bothKinds runs the test for the writing validator and for the observer.
func bothKinds(t *testing.T, test func(t *testing.T, readOnly bool)) {
	for name, readOnly := range map[string]bool{"leader": false, "observer": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { test(t, readOnly) })
		})
	}
}

const minutes, hours = time.Minute, time.Hour

func TestUnanswered_StartupCheckIsRepeatedAndTheRefusalArrives(t *testing.T) {
	bothKinds(t, func(t *testing.T, readOnly bool) {
		p := newProcess(t, readOnly, inTurn(errOffline, errRevoked))
		p.run(t)
		if p.mgr.State() != StateActive {
			t.Fatalf("a check without an answer made the license %s", p.mgr.State())
		}
		after(3 * minutes)
		p.wantRequests(t, 0, 2*minutes)
		if p.mgr.State() != StateInvalid || !p.mgr.PlatformRefused() {
			t.Fatalf("state %s, refused %v; want the refusal applied", p.mgr.State(), p.mgr.PlatformRefused())
		}
	})
}

func TestUnanswered_AYesReturnsToTheOrdinaryPace(t *testing.T) {
	bothKinds(t, func(t *testing.T, readOnly bool) {
		p := newProcess(t, readOnly, inTurn(errOffline, errOffline, nil))
		p.mgr.OnStateChange(func(from, to LicenseState) { t.Errorf("the license went from %s to %s", from, to) })
		p.run(t)
		after(100 * hours)
		p.wantRequests(t, 0, 2*minutes, 6*minutes, 48*hours+6*minutes, 96*hours+6*minutes)
	})
}

func TestUnanswered_AnAnswerAtTheStartCostsNothingMore(t *testing.T) {
	bothKinds(t, func(t *testing.T, readOnly bool) {
		p := newProcess(t, readOnly, inTurn(nil))
		p.run(t)
		after(100 * hours)
		p.wantRequests(t, 0, 48*hours, 96*hours)
	})
}

// The check of every second day is owed as much as the one of the start.
func TestUnanswered_OrdinaryCheckIsRepeatedToo(t *testing.T) {
	bothKinds(t, func(t *testing.T, readOnly bool) {
		p := newProcess(t, readOnly, inTurn(nil, errOffline, errRevoked))
		p.run(t)
		after(48*hours + 3*minutes)
		p.wantRequests(t, 0, 48*hours, 48*hours+2*minutes)
		if !p.mgr.PlatformRefused() {
			t.Fatal("the refusal did not arrive")
		}
	})
}

// A hub without a way out asks ever more rarely, works until the days without contact are over,
// and is then asked about every two minutes, as before. The turn that ends the license asks once.
func TestUnanswered_ALongOutage(t *testing.T) {
	bothKinds(t, func(t *testing.T, readOnly bool) {
		p := newProcess(t, readOnly, inTurn(errOffline))
		p.run(t)

		after(13*24*hours - minutes) // the license was confirmed a day before the start
		if p.mgr.State() != StateActive {
			t.Fatalf("state %s before the 14 days without contact are over", p.mgr.State())
		}
		got := p.platform.requests()
		var pauses []time.Duration
		for i := range len(got) - 1 {
			pauses = append(pauses, got[i+1]-got[i])
		}
		want := []time.Duration{2 * minutes, 4 * minutes, 8 * minutes, 16 * minutes, 32 * minutes, 64 * minutes, 128 * minutes, 256 * minutes}
		if len(pauses) < len(want) || !slices.Equal(pauses[:len(want)], want) {
			t.Fatalf("pauses %v, want them to start with %v", pauses, want)
		}
		for _, pause := range pauses[len(want):] {
			if pause != maxRetryPause {
				t.Fatalf("a pause of %s after the growing ones, want %s", pause, maxRetryPause)
			}
		}

		for p.mgr.State() == StateActive && time.Since(p.platform.born) < 15*24*hours {
			after(minutes)
		}
		if p.mgr.State() != StateInvalid || p.mgr.PlatformRefused() {
			t.Fatalf("state %s, refused %v; want out of contact", p.mgr.State(), p.mgr.PlatformRefused())
		}
		before := len(p.platform.requests())
		after(5 * minutes)
		got = p.platform.requests()
		if asked := len(got) - before; asked != 2 {
			t.Fatalf("asked %d times in the five minutes after the end, want 2", asked)
		}
		for i := range len(got) - 1 {
			if got[i+1] == got[i] {
				t.Fatalf("asked twice at %v", got[i])
			}
		}
	})
}

// Without a license there is nothing to ask about, so nothing is owed.
func TestUnanswered_NoLicenseOwesNoCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newProcess(t, true, inTurn(nil))
		p.mgr.ForceState(nil, StateNoLicense)
		p.run(t)
		if next := p.nextInterval(); next != 48*hours {
			t.Fatalf("the next look is in %s, want 48h", next)
		}
		p.wantRequests(t)
	})
}

// Everything that is neither a yes nor the platform's own refusal leaves the check owed.
func TestUnanswered_WhatIsNoAnswer(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		platform *slowPlatform
		certs    certificates
		identity error
		owed     bool
	}{
		"no connection":             {platform: &slowPlatform{err: errOffline}, owed: true},
		"a proxy's own 403":         {platform: &slowPlatform{err: &PermanentError{StatusCode: 403, Message: "blocked"}}, owed: true},
		"a forged certificate":      {platform: &slowPlatform{result: PlatformResult{PEM: []byte("forged")}}, owed: true},
		"an answer of last year":    {platform: &slowPlatform{result: PlatformResult{PEM: []byte("held"), Nonce: "asked now"}}, owed: true},
		"no identity":               {platform: &slowPlatform{}, identity: errors.New("connection refused"), owed: true},
		"a refusal":                 {platform: &slowPlatform{err: errRevoked}},
		"a yes":                     {platform: &slowPlatform{result: PlatformResult{PEM: []byte("held")}}},
		"nothing for an air-gapped": {platform: &slowPlatform{err: errOffline}, certs: airGapped()},
	} {
		t.Run(name, func(t *testing.T) {
			certs := tc.certs
			if certs == nil {
				certs = certificates{"held": seatedLicense("held", 50, daysAgo(1))}
			}
			mgr := managerHolding(t, "held", certs)
			v := validatorOf(t, mgr, tc.platform, nil, EncryptionConfig{})
			v.config.ReadOnly = true
			v.startupPending.Store(true) // as Start leaves it for its first check
			if tc.identity != nil {
				mgr.SetFingerprintProvider(&recoveringFP{err: tc.identity})
			}

			v.runValidation(ctx)

			if v.startupPending.Load() {
				t.Error("the startup check is still pending: a check without an answer is unanswered's to repeat")
			}
			if got := v.checkOwed(); got != tc.owed {
				t.Fatalf("a check is owed: %v, want %v", got, tc.owed)
			}
			want := 48 * hours
			if tc.owed || mgr.PlatformRefused() {
				want = 2 * minutes
			}
			if got := v.nextInterval(); got != want {
				t.Fatalf("next check in %s, want %s", got, want)
			}
		})
	}
}

func airGapped() certificates {
	data := seatedLicense("held", 50, daysAgo(1))
	data.TTL, data.HWID = 0, testHWID
	return certificates{"held": data}
}

// A replica's observer leaves the startup check to the writer while the replica leads, and gets
// it back if the replica stops leading with no yes from the writer.
func TestUnanswered_TheCheckLeftToTheWriter(t *testing.T) {
	t.Run("comes back when the writer got no answer", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var leading atomic.Bool
			leading.Store(true)
			p := newProcess(t, true, inTurn(errRevoked))
			p.config.Skip = leading.Load
			p.run(t)
			after(3 * minutes)
			p.wantRequests(t)
			leading.Store(false)
			after(2 * minutes)
			p.wantRequests(t, 4*minutes)
			if !p.mgr.PlatformRefused() {
				t.Fatal("the refusal did not arrive")
			}
		})
	})
	t.Run("is over with the writer's yes", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var leading atomic.Bool
			leading.Store(true)
			p := newProcess(t, true, inTurn(nil))
			p.config.Skip = leading.Load
			p.run(t)
			p.confirm(t, "key")
			after(3 * minutes)
			leading.Store(false)
			after(47 * hours)
			p.wantRequests(t)
		})
	})
}

// epoch runs v as the leader until stop, which waits for the epoch to end.
func epoch(t *testing.T, v *LicenseValidator) (stop func()) {
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); v.RunEpoch(ctx) }()
	synctest.Wait()
	return func() { cancel(); <-done; synctest.Wait() }
}

// A replica that stops leading while its writer still owes a check makes it at once: its
// observer had its own answer before the replica led, and would wait out the whole interval.
func TestUnanswered_AReplicaThatStopsLeadingMakesTheOwedCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var leading atomic.Bool
		observer := newProcess(t, true, inTurn(nil, errRevoked))
		observer.config.Skip = leading.Load
		platform := &clockedPlatform{born: time.Now(), key: "key", answer: inTurn(nil, errOffline)}
		writer := validatorOf(t, observer.mgr, platform, NewK8sSecretStorage(fake.NewSimpleClientset(), "ns", nil), EncryptionConfig{})
		writer.config.Successor = observer.LicenseValidator

		observer.run(t)
		after(minutes / 2)
		leading.Store(true)
		stop := epoch(t, writer)
		after(48*hours + minutes)
		process{writer, observer.mgr, platform}.wantRequests(t, minutes/2, 48*hours+minutes/2)
		leading.Store(false)
		stop()

		observer.wantRequests(t, 0, 48*hours+3*minutes/2)
		if !observer.mgr.PlatformRefused() {
			t.Fatal("the refusal did not arrive")
		}
	})
}

// The handover is owed only for a check without an answer, and then it does not matter how
// lately the observer had its own.
func TestUnanswered_WhatAReplicaOwesWhenItStopsLeading(t *testing.T) {
	for name, tc := range map[string]struct {
		writer error
		yes    bool // a key entered in this process before the epoch ends
		want   []time.Duration
	}{
		"the writer got no answer":       {writer: errOffline, want: []time.Duration{0, 3 * minutes / 2}},
		"the writer got its answer":      {want: []time.Duration{0}},
		"no answer, then a yes to a key": {writer: errOffline, yes: true, want: []time.Duration{0}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				observer := newProcess(t, true, inTurn(nil))
				writer := validatorOf(t, observer.mgr, &clockedPlatform{born: time.Now(), key: "key", answer: inTurn(tc.writer)}, nil, EncryptionConfig{})
				writer.config.ReadOnly = true
				writer.config.Successor = observer.LicenseValidator
				observer.run(t)
				after(minutes / 2)
				stop := epoch(t, writer)
				after(minutes)
				if tc.yes {
					observer.confirm(t, "key")
				}
				stop()
				after(hours)
				observer.wantRequests(t, tc.want...)
			})
		})
	}
}

// The pauses of one epoch are not carried into the next.
func TestUnanswered_EveryEpochStartsWithTheShortPause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newProcess(t, false, inTurn(errOffline))
		stop := epoch(t, p.LicenseValidator)
		after(7 * minutes)
		stop()
		stop = epoch(t, p.LicenseValidator)
		after(3 * minutes)
		stop()
		p.wantRequests(t, 0, 2*minutes, 6*minutes, 7*minutes, 9*minutes)
	})
}

// confirm installs a license the platform has just said yes to in this process: a key entered
// here, or the certificate of the writer beside this observer.
func (p process) confirm(t *testing.T, key string) {
	t.Helper()
	defer p.mgr.LockInstall()()
	certs := certificates{key: seatedLicense(key, 50, time.Now())}
	p.mgr.SetProvider(certs)
	p.mgr.NoteConfirmed(certs[key])
	if err := p.mgr.ReloadFromBytes([]byte(key), nil); err != nil {
		t.Fatal(err)
	}
	p.platform.mu.Lock()
	p.platform.key = key
	p.platform.mu.Unlock()
	p.mgr.SetProvider(signedNow{})
}

// A yes between two repeats, to a key entered here or to the writer beside this observer,
// settles the check: the next one is an ordinary one.
func TestUnanswered_AYesFromElsewhereInTheProcess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newProcess(t, true, inTurn(errOffline, nil))
		p.run(t)
		after(minutes)
		p.confirm(t, "another key")
		after(49 * hours)
		p.wantRequests(t, 0, 48*hours+minutes)
	})
}

// That yes settles nothing once the license has ended after it, or another replica's
// certificate has taken its place.
func TestUnanswered_AYesThatNoLongerSpeaksForTheLicense(t *testing.T) {
	t.Run("the term ended", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := newProcess(t, true, inTurn(errOffline))
			p.run(t)
			after(minutes / 2)
			p.confirm(t, "key")
			p.mgr.ForceState(p.mgr.Data(), StateExpired)
			synctest.Wait()
			p.wantRequests(t, 0, minutes/2)
		})
	})
	t.Run("a newer certificate", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := newProcess(t, true, inTurn(errOffline, nil))
			p.run(t)
			after(minutes / 2)
			p.confirm(t, "key")
			after(minutes / 2)
			if err := p.mgr.ReloadFromBytes([]byte("key"), nil); err != nil {
				t.Fatal(err)
			}
			after(2 * minutes)
			p.wantRequests(t, 0, 2*minutes)
		})
	})
}

// The platform took the refused key back, but the Secret could not be written, so the refusal
// stands here: the next check comes at its own time all the same.
func TestValidator_AYesThatWasNotStoredPutsOffNoCheckOfARefusedLicense(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newProcess(t, true, inTurn(errRevoked, errRevoked, errRevoked, nil))
		p.run(t)
		after(13 * minutes) // refused at 0, 2 and 6 minutes; the next check is at 14
		confirmedAgo(p.mgr, "key", 0)
		after(2 * minutes)
		p.wantRequests(t, 0, 2*minutes, 6*minutes, 14*minutes)
		if p.mgr.State() != StateActive {
			t.Fatalf("state %s after the platform's yes", p.mgr.State())
		}
	})
}

// The leader renews the certificate in the Secret just before every check of a replica that
// reads it. That is the leader's yes: the replica still asks for itself, every 48 hours.
func TestObserver_TheLeadersCertificatePutsOffNoCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newProcess(t, true, inTurn(nil))
		p.run(t)
		for range 3 {
			after(47 * hours)
			if err := p.mgr.ReloadFromBytes([]byte("key"), nil); err != nil {
				t.Fatal(err)
			}
			after(hours)
		}
		p.wantRequests(t, 0, 48*hours, 96*hours, 144*hours)
	})
}

// A turn between two checks, here for a license that went and came back, does not put the next
// one off.
func TestValidator_ATurnBetweenTheChecksPutsOffNoCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newProcess(t, true, inTurn(nil))
		p.run(t)
		after(20 * hours)
		held := p.mgr.Data()
		p.mgr.ForceState(nil, StateNoLicense)
		p.mgr.ForceState(held, StateActive)
		after(29 * hours)
		p.wantRequests(t, 0, 48*hours)
	})
}

// The answer to the startup check was about a certificate another replica replaced meanwhile:
// the one held now has not been asked about in this process.
func TestUnanswered_TheCertificateChangedDuringTheStartupCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var p process
		p = newProcess(t, true, func(n int) error {
			if n == 1 {
				if err := p.mgr.ReloadFromBytes([]byte("key"), nil); err != nil {
					t.Error(err)
				}
			}
			return errRevoked
		})
		p.run(t)
		if p.mgr.State() != StateActive {
			t.Fatalf("an answer about the previous certificate made the license %s", p.mgr.State())
		}
		after(3 * minutes)
		p.wantRequests(t, 0, 2*minutes)
		if !p.mgr.PlatformRefused() {
			t.Fatal("the refusal did not arrive")
		}
	})
}
