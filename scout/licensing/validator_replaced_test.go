// validator_replaced_test.go covers what happens to a license while the platform is being asked:
// an answer about the previous one touches neither the license installed
// meanwhile nor its Secret; a certificate that cannot be encrypted is not written; a refusal is
// asked about again after an unreadable Secret and counted per key; the end of the term asks at
// once; and what a hub says about a license out of contact, at the start too.
package licensing

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"vortilis.com/vorpilot/internal/enterprise/fingerprint"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// slowPlatform runs meanwhile before it answers a validation.
type slowPlatform struct {
	mockOnlineProvider
	meanwhile func()
	result    PlatformResult
	err       error
}

func (p *slowPlatform) Validate(context.Context, string, fingerprint.Vector, *fingerprint.Vector) (PlatformResult, error) {
	atomic.AddInt32(&p.validateCalled, 1)
	if p.meanwhile != nil {
		p.meanwhile()
	}
	return p.result, p.err
}

// certificates parses the bytes of a name to its license.
type certificates map[string]*LicenseData

func (c certificates) Parse(pem []byte) (*LicenseData, error) {
	if data := c[string(pem)]; data != nil {
		return data, nil
	}
	return nil, errors.New("the signature does not verify")
}

func seatedLicense(key string, seats int, confirmed time.Time) *LicenseData {
	return &LicenseData{
		Provider: ProviderPlatform, Plan: PlanServerStd, LicenseKey: key, TTL: 86400, MaxUsers: &seats,
		FPVector: testVector("fp-test"), IssuedAt: confirmed, Expiry: time.Now().Add(300 * 24 * time.Hour),
	}
}

func daysAgo(days int) time.Time { return time.Now().Add(-time.Duration(days) * 24 * time.Hour) }

// confirmedAgo makes the platform's last yes in this process one to key, that long ago. The
// platform's clock is a minute ahead of ours.
func confirmedAgo(mgr *LicenseManager, key string, ago time.Duration) {
	mgr.NoteConfirmed(&LicenseData{LicenseKey: key, IssuedAt: time.Now().Add(time.Minute - ago)})
	mgr.mu.Lock()
	mgr.confirmedAt = time.Now().Add(-ago)
	mgr.mu.Unlock()
}

func managerHolding(t *testing.T, name string, certs certificates) *LicenseManager {
	t.Helper()
	mgr := newManagerWithFP("/nonexistent", ModeStandalone)
	mgr.SetProvider(certs)
	if err := mgr.ReloadFromBytes([]byte(name), nil); err != nil {
		t.Fatal(err)
	}
	return mgr
}

func validatorOf(t *testing.T, mgr *LicenseManager, p OnlineLicenseProvider, store LicenseSecretStorage, enc EncryptionConfig) *LicenseValidator {
	t.Helper()
	return NewLicenseValidator(mgr, p, NewFileStorage(filepath.Join(t.TempDir(), "license"), enc, nil), store,
		ValidatorConfig{ValidationInterval: 48 * time.Hour, OfflineGraceDays: 14, InvalidRetryInterval: 2 * time.Minute}, nil)
}

func TestValidator_AnAnswerAboutTheReplacedLicenseIsIgnored(t *testing.T) {
	for name, tc := range map[string]struct {
		confirmed time.Time
		err       error
		result    PlatformResult
	}{
		"a time-out past the offline days": {daysAgo(20), errors.New("i/o timeout"), PlatformResult{}},
		"a refusal":                        {daysAgo(3), &PermanentError{StatusCode: 404, Code: codeInvalidKey, Message: "License is not active"}, PlatformResult{}},
		"a success":                        {daysAgo(3), nil, PlatformResult{PEM: []byte("old")}},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			store := NewK8sSecretStorage(fake.NewSimpleClientset(), "ns", nil)
			if err := store.Save(ctx, []byte("old"), nil); err != nil {
				t.Fatal(err)
			}
			mgr := managerHolding(t, "old", certificates{"old": seatedLicense("old", 50, tc.confirmed), "new": seatedLicense("new", 500, time.Now())})
			p := &slowPlatform{err: tc.err, result: tc.result}
			v := validatorOf(t, mgr, p, store, EncryptionConfig{})
			p.meanwhile = func() { // LicenseService installs a new key
				defer mgr.LockInstall()()
				_ = store.Save(ctx, []byte("new"), nil)
				mgr.ClearStatusMessage()
				_ = mgr.ReloadFromBytes([]byte("new"), nil)
			}
			v.runValidation(ctx)
			mgr.RecomputeState()

			if seats, entitled := mgr.EntitledSeats(); !entitled || seats != 500 || mgr.StatusMessage() != "" {
				t.Errorf("seats = %d (%v), state %s, message %q; want the new license untouched", seats, entitled, mgr.State(), mgr.StatusMessage())
			}
			stored, err := store.GetSecretData(ctx)
			if err != nil || string(stored[secretKeyLicense]) != "new" {
				t.Errorf("the Secret holds %q (%v), want the new license", stored[secretKeyLicense], err)
			}
		})
	}
}

// A certificate written in the clear beside the salt reads as damaged on every replica.
func TestSaveToSecret_NothingIsWrittenThatCannotBeEncrypted(t *testing.T) {
	ctx := context.Background()
	salt := make([]byte, 32)
	salt[0] = 7
	encrypted, err := encryptWithSalt([]byte("old"), salt)
	if err != nil {
		t.Fatal(err)
	}
	cs := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: "ns"},
		Data:       map[string][]byte{secretKeySalt: salt, secretKeyLicense: encrypted},
	})
	var reads int32
	cs.PrependReactor("get", "secrets", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
		if atomic.AddInt32(&reads, 1) == 1 {
			return true, nil, errors.New("etcdserver: leader changed")
		}
		return false, nil, nil
	})
	mgr := managerHolding(t, "old", certificates{"old": seatedLicense("key", 500, daysAgo(3))})
	v := validatorOf(t, mgr, &slowPlatform{result: PlatformResult{PEM: []byte("old")}}, NewK8sSecretStorage(cs, "ns", nil), EncryptionConfig{Enabled: true})

	v.runValidation(ctx)
	secret, err := cs.CoreV1().Secrets("ns").Get(ctx, secretName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if string(secret.Data[secretKeyLicense]) != string(encrypted) {
		t.Fatalf("the Secret holds %q, want what was there", secret.Data[secretKeyLicense])
	}
	if mgr.State() != StateActive {
		t.Errorf("state here = %s", mgr.State())
	}
}

func TestValidator_ARefusalIsAskedAboutAgainAfterAnUnreadableSecret(t *testing.T) {
	mgr := managerHolding(t, "first", certificates{"first": seatedLicense("key", 500, daysAgo(3)), "again": seatedLicense("key", 500, time.Now())})
	p := &slowPlatform{err: &PermanentError{StatusCode: 403, Code: codeMachineMismatch, Message: "not active on this hub"}}
	v := validatorOf(t, mgr, p, nil, EncryptionConfig{})
	v.runValidation(context.Background())
	_ = mgr.ReloadFromBytes([]byte("garbage"), nil)
	_ = mgr.ReloadFromBytes([]byte("again"), nil) // the key entered again on another replica
	if mgr.IsActive() {
		t.Fatal("reading the certificate lifted the refusal")
	}
	p.err, p.result = nil, PlatformResult{PEM: []byte("again")}
	v.config.ReadOnly = true
	v.runValidation(context.Background())
	if !mgr.IsActive() {
		t.Fatalf("state = %s after the platform's yes", mgr.State())
	}
}

func TestValidator_RefusalsAreCountedPerKey(t *testing.T) {
	mgr := managerHolding(t, "old", certificates{"old": seatedLicense("old", 50, daysAgo(3)), "new": seatedLicense("new", 500, time.Now())})
	v := validatorOf(t, mgr, &slowPlatform{err: &PermanentError{StatusCode: 404, Code: codeInvalidKey, Message: "no"}}, nil, EncryptionConfig{})
	for range 9 {
		v.runValidation(context.Background())
	}
	if v.nextInterval() != maxRetryPause {
		t.Fatalf("pause after nine refusals = %s", v.nextInterval())
	}
	mgr.ClearStatusMessage() // another key entered here (LicenseService)
	_ = mgr.ReloadFromBytes([]byte("new"), nil)
	v.runValidation(context.Background())
	if v.nextInterval() != 2*time.Minute {
		t.Fatalf("pause after the first refusal of another key = %s, want 2m", v.nextInterval())
	}
}

// A renewed license looks like an ended one until the platform is asked.
func TestValidator_TheEndOfTheTermAsksAtOnce(t *testing.T) {
	data := seatedLicense("key", 50, time.Now())
	data.Expiry = time.Now().Add(100 * time.Millisecond)
	p := &slowPlatform{result: PlatformResult{PEM: []byte("the same term")}}
	v, mgr := mkLoopValidator(t, data, p, StateExpiringSoon, 48*time.Hour, 2*time.Minute)
	v.config.ReadOnly = true
	ctx, cancel := context.WithCancel(context.Background())
	defer func() { cancel(); v.Stop() }()
	go v.Start(ctx)
	waitForValidations(t, p.getValidateCalled, 1, time.Second)
	time.Sleep(120 * time.Millisecond)
	mgr.RecomputeState() // the expiry tick
	waitForValidations(t, p.getValidateCalled, 2, time.Second)
	if mgr.State() != StateExpired || v.nextInterval() != maxRetryPause {
		t.Errorf("state %s, next check in %s; want expired, 6h", mgr.State(), v.nextInterval())
	}
}

// The request that is under way when the last day passes left before it, so it is no answer.
func TestValidator_AnEndDuringARequestAsksAgain(t *testing.T) {
	data := seatedLicense("key", 50, time.Now())
	data.Expiry = time.Now().Add(50 * time.Millisecond)
	mgr := managerHolding(t, "key", certificates{"key": data})
	p := &slowPlatform{err: errors.New("i/o timeout")}
	p.meanwhile = func() {
		if p.getValidateCalled() == 1 {
			time.Sleep(80 * time.Millisecond)
			mgr.RecomputeState()
		}
	}
	v := validatorOf(t, mgr, p, nil, EncryptionConfig{})
	ctx, cancel := context.WithCancel(context.Background())
	go v.Start(ctx)
	waitForValidations(t, p.getValidateCalled, 2, time.Second)
	time.Sleep(50 * time.Millisecond)
	cancel()
	v.Stop()
	if n := p.getValidateCalled(); n != 2 {
		t.Errorf("checks = %d, want the one under way and one after the end", n)
	}
}

// A check is due by the platform's last yes to this key in this process and by this machine's
// clock, whatever the certificate held is dated: it may be another replica's, and the platform's
// clock may be ahead.
func TestValidator_DueByTheLastYesHere(t *testing.T) {
	for name, tc := range map[string]struct {
		confirmed string // the key the platform said yes to
		ago       time.Duration
		want      int
	}{
		"two days ago":              {"key", 48 * time.Hour, 1},
		"an hour early":             {"key", 47 * time.Hour, 0},
		"just now, but another key": {"another key", 0, 1},
	} {
		mgr := managerHolding(t, "key", certificates{"key": seatedLicense("key", 50, time.Now().Add(time.Minute))})
		confirmedAgo(mgr, tc.confirmed, tc.ago)
		p := &slowPlatform{err: errors.New("i/o timeout")}
		validatorOf(t, mgr, p, nil, EncryptionConfig{}).checkAndValidate(context.Background())
		if n := p.getValidateCalled(); n != tc.want {
			t.Errorf("%s: %d checks, want %d", name, n, tc.want)
		}
	}
}

func TestValidator_OutOfContactKeepsItsReason(t *testing.T) {
	mgr := managerHolding(t, "key", certificates{"key": seatedLicense("key", 50, daysAgo(20))})
	v := validatorOf(t, mgr, &slowPlatform{err: errors.New("no route to host")}, nil, EncryptionConfig{})
	v.runValidation(context.Background())
	if mgr.StatusMessage() != graceCeilingReason {
		t.Errorf("message = %q", mgr.StatusMessage())
	}
	// A refusal explains more, and stays.
	mgr.ForceStateWithMessage(mgr.Data(), StateInvalid, "withdrawn")
	v.runValidation(context.Background())
	if mgr.StatusMessage() != "withdrawn" || !mgr.PlatformRefused() {
		t.Errorf("message = %q, refused %v", mgr.StatusMessage(), mgr.PlatformRefused())
	}
}

func TestGraceDaysRemaining_CountsBegunDaysAndTheOfflineCeiling(t *testing.T) {
	for name, tc := range map[string]struct {
		endedDaysAgo, confirmedDaysAgo, ttl, want int
	}{
		"in contact":           {2, 1, 86400, 13},
		"the last hour":        {14, 1, 86400, 1},
		"out of contact first": {2, 5, 86400, 10},
		"air-gapped":           {2, 300, 0, 13},
	} {
		// An hour short of whole days ago, so an hour of one more day is left.
		data := seatedLicense("key", 50, daysAgo(tc.confirmedDaysAgo).Add(time.Hour))
		data.Expiry, data.TTL = daysAgo(tc.endedDaysAgo).Add(time.Hour), tc.ttl
		mgr := newManagerWithFP("/nonexistent", ModeStandalone)
		mgr.ForceState(data, StateExpired)
		if got := mgr.GraceDaysRemaining(); got != tc.want {
			t.Errorf("%s: %d days, want %d", name, got, tc.want)
		}
	}
}

// fileLog is a logger and what it has written so far.
func fileLog(t *testing.T) (*logpkg.Logger, func() string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "log")
	log, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelInfo, Format: "text", Output: path})
	if err != nil {
		t.Fatal(err)
	}
	return log, func() string {
		written, _ := os.ReadFile(path)
		return string(written)
	}
}

func TestResolver_StartedWithALicenseThatIsOverSaysSo(t *testing.T) {
	log, logged := fileLog(t)
	mgr := newManagerWithFP("/nonexistent", ModeStandalone)
	NewResolver(mgr, ModeStandalone, log)
	if logged() != "" {
		t.Fatalf("a hub without a license warned: %s", logged())
	}
	mgr.ForceState(nil, StateInvalid)
	NewResolver(mgr, ModeStandalone, log)
	if !strings.Contains(logged(), "the license is not in force (invalid)") {
		t.Fatalf("log = %q", logged())
	}
}
