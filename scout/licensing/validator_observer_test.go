// validator_observer_test.go covers the read-only validator that follower
// replicas and consumer roles run: it asks the platform, applies the verdict to its own
// manager, and never writes the store.
package licensing

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// newObserver builds a ReadOnly validator over a manager holding `held`, whose parser
// returns `fresh` for any certificate (the platform's re-signed answer).
func newObserver(t *testing.T, held, fresh *LicenseData, provider *mockOnlineProvider, skip func() bool) (*LicenseValidator, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "license.polar")
	mgr := newManagerWithFP("/nonexistent", ModeStandalone)
	mgr.SetProvider(&mockProvider{result: fresh})
	mgr.mu.Lock()
	mgr.current = held
	mgr.state = StateActive
	mgr.mu.Unlock()
	v := NewLicenseValidator(mgr, provider, NewFileStorage(path, EncryptionConfig{}, nil), nil,
		ValidatorConfig{ValidationInterval: time.Hour, OfflineGraceDays: 7, ReadOnly: true, Skip: skip}, nil)
	return v, path
}

func onlineLicense(issued time.Time) *LicenseData {
	return &LicenseData{
		TTL: 86400, LicenseKey: "vorp.pd.k", Plan: PlanServerBeta, Provider: ProviderPlatform,
		Created: issued.Add(-time.Hour), Expiry: time.Now().Add(100 * 24 * time.Hour),
		IssuedAt: issued, FPVector: testVector("fp-test"),
	}
}

func TestObserver_SuccessRefreshesMemoryButWritesNothing(t *testing.T) {
	held := onlineLicense(time.Now().Add(-30 * time.Hour))
	fresh := onlineLicense(time.Now())
	provider := &mockOnlineProvider{validatePEM: []byte("-----BEGIN LICENSE FILE-----\nfresh\n-----END LICENSE FILE-----\n")}
	v, path := newObserver(t, held, fresh, provider, nil)

	v.performValidation(context.Background())

	if provider.getValidateCalled() != 1 {
		t.Fatalf("Validate called %d times, want 1", provider.getValidateCalled())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("observer wrote the license file (stat err = %v)", err)
	}
	if got := v.manager.Data(); got == nil || !got.IssuedAt.Equal(fresh.IssuedAt) {
		t.Errorf("manager holds IssuedAt %v, want the fresh certificate's %v", got.IssuedAt, fresh.IssuedAt)
	}
	if v.manager.State() != StateActive {
		t.Errorf("state = %q, want active", v.manager.State())
	}
}

func TestObserver_RefusalIsAppliedAndSurvivesASecretReload(t *testing.T) {
	held := onlineLicense(time.Now().Add(-time.Hour))
	perm := &PermanentError{StatusCode: 404, Code: codeInvalidKey, Message: "License is not active"}
	v, _ := newObserver(t, held, held, &mockOnlineProvider{validateErr: perm}, nil)

	v.performValidation(context.Background())
	if v.manager.State() != StateInvalid || v.manager.StatusMessage() != "License is not active" {
		t.Fatalf("after refusal: state %q, message %q", v.manager.State(), v.manager.StatusMessage())
	}

	// Someone puts the same (still validly signed) certificate back into the Secret: the
	// watcher reloads it, and the standing verdict must hold.
	if err := v.manager.ReloadFromBytes([]byte("-----BEGIN LICENSE FILE-----\nold\n-----END LICENSE FILE-----\n"), nil); err != nil {
		t.Fatalf("ReloadFromBytes: %v", err)
	}
	if v.manager.State() == StateActive {
		t.Error("a Secret reload of the refused license restored access")
	}
}

func TestObserver_SkipStandsDown(t *testing.T) {
	provider := &mockOnlineProvider{validatePEM: []byte("x")}
	leading := true
	v, _ := newObserver(t, onlineLicense(time.Now().Add(-time.Hour)), onlineLicense(time.Now()), provider, func() bool { return leading })

	v.performValidation(context.Background())
	if provider.getValidateCalled() != 0 {
		t.Fatalf("observer asked the platform while its replica leads")
	}
	leading = false
	v.performValidation(context.Background())
	if provider.getValidateCalled() != 1 {
		t.Fatalf("observer did not ask once its replica stopped leading")
	}
}
