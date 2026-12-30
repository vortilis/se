// k8s_watcher_test.go tests SecretWatcher (K8s Secret watch for license propagation)
// and ReloadFromBytes (in-memory PEM parsing without disk I/O).
// Uses fake.NewSimpleClientset() for K8s API simulation.
package licensing

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// --- ReloadFromBytes unit tests ---

func TestReloadFromBytes_NilBytes_StateNoLicense(t *testing.T) {
	mgr := NewLicenseManager("/nonexistent", ModeStandalone, EncryptionConfig{}, nil)

	if err := mgr.ReloadFromBytes(nil, nil); err != nil {
		t.Fatalf("ReloadFromBytes(nil): %v", err)
	}
	if mgr.State() != StateNoLicense {
		t.Errorf("state = %q, want %q", mgr.State(), StateNoLicense)
	}
}

func TestReloadFromBytes_EmptyBytes_StateNoLicense(t *testing.T) {
	mgr := NewLicenseManager("/nonexistent", ModeStandalone, EncryptionConfig{}, nil)

	if err := mgr.ReloadFromBytes([]byte{}, nil); err != nil {
		t.Fatalf("ReloadFromBytes(empty): %v", err)
	}
	if mgr.State() != StateNoLicense {
		t.Errorf("state = %q, want %q", mgr.State(), StateNoLicense)
	}
}

func TestReloadFromBytes_ValidPEM_WithProvider(t *testing.T) {
	mgr := NewLicenseManager("/nonexistent", ModeStandalone, EncryptionConfig{}, nil)

	mock := &mockProvider{
		result: &LicenseData{
			ID:       "test-id",
			Plan:     PlanServerStd,
			Provider: ProviderPlatform,
			Created:  time.Now().Add(-24 * time.Hour),
			Expiry:   time.Now().Add(365 * 24 * time.Hour),
		},
	}
	mgr.SetProvider(mock)

	pemBytes := []byte("-----BEGIN LICENSE FILE-----\ntest\n-----END LICENSE FILE-----\n")
	if err := mgr.ReloadFromBytes(pemBytes, nil); err != nil {
		t.Fatalf("ReloadFromBytes: %v", err)
	}
	if !mock.parseCalled.Load() {
		t.Error("provider.Parse() was not called")
	}
	if mgr.State() != StateActive {
		t.Errorf("state = %q, want %q", mgr.State(), StateActive)
	}
}

func TestReloadFromBytes_ParseError_NoPrevious_StateInvalid(t *testing.T) {
	mgr := NewLicenseManager("/nonexistent", ModeStandalone, EncryptionConfig{}, nil)

	mock := &mockProvider{err: fmt.Errorf("parse failed")}
	mgr.SetProvider(mock)

	pemBytes := []byte("bad-pem-data")
	err := mgr.ReloadFromBytes(pemBytes, nil)
	if err == nil {
		t.Fatal("expected error for parse failure without previous state")
	}
	if mgr.State() != StateInvalid {
		t.Errorf("state = %q, want %q", mgr.State(), StateInvalid)
	}
}

// A Secret whose contents stop parsing invalidates, exactly as a file does.
func TestReloadFromBytes_ParseError_Invalidates(t *testing.T) {
	mgr := NewLicenseManager("/nonexistent", ModeStandalone, EncryptionConfig{}, nil)

	// Set up valid initial state via provider
	validMock := &mockProvider{
		result: &LicenseData{
			ID:      "valid",
			Plan:    PlanServerStd,
			Created: time.Now().Add(-24 * time.Hour),
			Expiry:  time.Now().Add(365 * 24 * time.Hour),
		},
	}
	mgr.SetProvider(validMock)
	if err := mgr.ReloadFromBytes([]byte("valid-pem"), nil); err != nil {
		t.Fatal(err)
	}
	if mgr.State() != StateActive {
		t.Fatalf("initial state = %q, want active", mgr.State())
	}

	mgr.SetProvider(&mockProvider{err: fmt.Errorf("corrupted")})

	if err := mgr.ReloadFromBytes([]byte("corrupted-pem"), nil); err == nil {
		t.Error("ReloadFromBytes returned nil for contents that do not parse")
	}
	if got := mgr.State(); got != StateInvalid {
		t.Errorf("state = %q, want %q — entitlement outlived the license it rested on", got, StateInvalid)
	}
}

func TestReloadFromBytes_PlanIncompatible_StateNoLicense(t *testing.T) {
	mgr := NewLicenseManager("/nonexistent", ModeStandalone, EncryptionConfig{}, nil)

	mock := &mockProvider{
		result: &LicenseData{
			ID:      "other-plan",
			Plan:    Plan("another"), // a plan this hub does not take
			Created: time.Now().Add(-24 * time.Hour),
			Expiry:  time.Now().Add(365 * 24 * time.Hour),
		},
	}
	mgr.SetProvider(mock)

	if err := mgr.ReloadFromBytes([]byte("pem"), nil); err != nil {
		t.Fatal(err)
	}
	if mgr.State() != StateNoLicense {
		t.Errorf("state = %q, want %q (incompatible plan)", mgr.State(), StateNoLicense)
	}
}

func TestReloadFromBytes_FiresCallbacks(t *testing.T) {
	mgr := NewLicenseManager("/nonexistent", ModeStandalone, EncryptionConfig{}, nil)

	var called atomic.Bool
	mgr.OnStateChange(func(old, new LicenseState) {
		called.Store(true)
	})

	mock := &mockProvider{
		result: &LicenseData{
			ID:      "test",
			Plan:    PlanServerStd,
			Created: time.Now().Add(-24 * time.Hour),
			Expiry:  time.Now().Add(365 * 24 * time.Hour),
		},
	}
	mgr.SetProvider(mock)

	if err := mgr.ReloadFromBytes([]byte("pem"), nil); err != nil {
		t.Fatal(err)
	}
	if !called.Load() {
		t.Error("state change callback was not fired")
	}
}

// --- SecretWatcher integration tests with fake clientset ---

func newTestSecret(ns string, data []byte) *corev1.Secret {
	secretData := map[string][]byte{}
	if data != nil {
		secretData[secretKeyLicense] = data
	}
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      secretName,
			Namespace: ns,
		},
		Data: secretData,
	}
}

func TestSecretWatcher_AddedEvent_CallsReloadFromBytes(t *testing.T) {
	mgr := NewLicenseManager("/nonexistent", ModeStandalone, EncryptionConfig{}, nil)

	pemData := []byte("-----BEGIN LICENSE FILE-----\ntest\n-----END LICENSE FILE-----\n")
	var parseCalls atomic.Int32
	mock := &trackingProvider{
		result: &LicenseData{
			ID:      "sw-test",
			Plan:    PlanServerStd,
			Created: time.Now().Add(-24 * time.Hour),
			Expiry:  time.Now().Add(365 * 24 * time.Hour),
		},
		calls: &parseCalls,
	}
	mgr.SetProvider(mock)

	ns := "test-ns"
	// Start with empty clientset -- create secret after watch is established
	client := fake.NewSimpleClientset()

	sw := NewSecretWatcher(client, ns, mgr, WatcherConfig{
		WatchInterval:    5 * time.Minute,
		DebounceInterval: 10 * time.Millisecond,
	}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go sw.Start(ctx)

	// Wait for watch to be established, then create the secret
	time.Sleep(200 * time.Millisecond)
	secret := newTestSecret(ns, pemData)
	_, err := client.CoreV1().Secrets(ns).Create(ctx, secret, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create secret: %v", err)
	}

	// Wait for the Added event to be processed
	deadline := time.After(5 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatalf("timeout: parseCalls=%d, state=%s", parseCalls.Load(), mgr.State())
		default:
			if parseCalls.Load() > 0 && mgr.State() == StateActive {
				cancel()
				sw.Stop()
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}

func TestSecretWatcher_ModifiedEvent_CallsReloadFromBytes(t *testing.T) {
	mgr := NewLicenseManager("/nonexistent", ModeStandalone, EncryptionConfig{}, nil)

	var parseCalls atomic.Int32
	mock := &trackingProvider{
		result: &LicenseData{
			ID:      "sw-modified",
			Plan:    PlanServerStd,
			Created: time.Now().Add(-24 * time.Hour),
			Expiry:  time.Now().Add(365 * 24 * time.Hour),
		},
		calls: &parseCalls,
	}
	mgr.SetProvider(mock)

	ns := "test-ns"
	// Start empty, create then update
	client := fake.NewSimpleClientset()

	sw := NewSecretWatcher(client, ns, mgr, WatcherConfig{
		WatchInterval:    5 * time.Minute,
		DebounceInterval: 10 * time.Millisecond,
	}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go sw.Start(ctx)

	// Wait for watch, then create with empty data, then update with PEM
	time.Sleep(200 * time.Millisecond)
	secret := newTestSecret(ns, nil)
	_, err := client.CoreV1().Secrets(ns).Create(ctx, secret, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create secret: %v", err)
	}
	time.Sleep(100 * time.Millisecond)

	secret.Data = map[string][]byte{
		secretKeyLicense: []byte("updated-pem-data"),
	}
	_, err = client.CoreV1().Secrets(ns).Update(ctx, secret, metav1.UpdateOptions{})
	if err != nil {
		t.Fatalf("update secret: %v", err)
	}

	// Wait for Modified event
	deadline := time.After(5 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatalf("timeout: parseCalls=%d, state=%s", parseCalls.Load(), mgr.State())
		default:
			if parseCalls.Load() >= 1 && mgr.State() == StateActive {
				cancel()
				sw.Stop()
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}

func TestSecretWatcher_DeletedEvent_DeterministicReset(t *testing.T) {
	mgr := NewLicenseManager("/nonexistent", ModeStandalone, EncryptionConfig{}, nil)

	// Set initial active state via provider
	mock := &mockProvider{
		result: &LicenseData{
			ID:      "to-delete",
			Plan:    PlanServerStd,
			Created: time.Now().Add(-24 * time.Hour),
			Expiry:  time.Now().Add(365 * 24 * time.Hour),
		},
	}
	mgr.SetProvider(mock)
	_ = mgr.ReloadFromBytes([]byte("valid"), nil)
	if mgr.State() != StateActive {
		t.Fatalf("initial state = %q, want active", mgr.State())
	}

	ns := "test-ns"
	// Start with empty clientset, create secret after watch
	client := fake.NewSimpleClientset()

	sw := NewSecretWatcher(client, ns, mgr, WatcherConfig{
		WatchInterval:    5 * time.Minute,
		DebounceInterval: 10 * time.Millisecond,
	}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go sw.Start(ctx)

	// Create then delete the secret to trigger both Added and Deleted events
	time.Sleep(200 * time.Millisecond)
	secret := newTestSecret(ns, []byte("pem"))
	_, err := client.CoreV1().Secrets(ns).Create(ctx, secret, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create secret: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	err = client.CoreV1().Secrets(ns).Delete(ctx, secretName, metav1.DeleteOptions{})
	if err != nil {
		t.Fatalf("delete secret: %v", err)
	}

	// Wait for Deleted event -> deterministic ReloadFromBytes(nil, nil) -> StateNoLicense
	deadline := time.After(5 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatalf("timeout: state=%s (expected no-license)", mgr.State())
		default:
			if mgr.State() == StateNoLicense {
				cancel()
				sw.Stop()
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}

// The license was removed while no watch was open: no event tells of it.
func TestSecretWatcher_NoticesADeletionBetweenTwoWatches(t *testing.T) {
	mgr := NewLicenseManager("/nonexistent", ModeStandalone, EncryptionConfig{}, nil)
	mgr.SetProvider(&mockProvider{result: activeLicense()})
	const ns = "test-ns"
	client := fake.NewSimpleClientset(newTestSecret(ns, []byte("pem")))
	silent := watch.NewRaceFreeFake() // the first watch says nothing before it ends
	var watches atomic.Int32
	client.PrependWatchReactor("secrets", func(k8stesting.Action) (bool, watch.Interface, error) {
		if watches.Add(1) == 1 {
			return true, silent, nil
		}
		return false, nil, nil
	})
	sw := NewSecretWatcher(client, ns, mgr, WatcherConfig{WatchInterval: time.Minute, DebounceInterval: 10 * time.Millisecond}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer func() { cancel(); sw.Stop() }()
	go sw.Start(ctx)
	waitForState := func(want LicenseState) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); mgr.State() != want; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("state = %s, want %s", mgr.State(), want)
			}
		}
	}
	waitForState(StateActive)
	for watches.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if err := client.CoreV1().Secrets(ns).Delete(ctx, secretName, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	silent.Stop()
	waitForState(StateNoLicense)
}

// An event that waits for the debounce when the watch ends is acted on.
func TestSecretWatcher_KeepsAnEventTheWatchEndedWith(t *testing.T) {
	sw := NewSecretWatcher(fake.NewSimpleClientset(), "test-ns", NewLicenseManager("/nonexistent", ModeStandalone, EncryptionConfig{}, nil),
		WatcherConfig{DebounceInterval: time.Hour}, nil)
	ending := watch.NewRaceFreeFake()
	ending.Delete(newTestSecret("test-ns", nil))
	ending.Stop()
	sw.consumeEvents(context.Background(), ending)
	select {
	case <-sw.changeCh:
	default:
		t.Fatal("the last event of the watch was dropped")
	}
	if !sw.deleted {
		t.Fatal("the signal is not about the deletion")
	}
}

func TestSecretWatcher_EmptyData_ReloadFromBytesNil(t *testing.T) {
	mgr := NewLicenseManager("/nonexistent", ModeStandalone, EncryptionConfig{}, nil)

	// Provider that should not be called with non-empty data
	mock := &mockProvider{
		result: &LicenseData{
			ID:      "should-not-activate",
			Plan:    PlanServerStd,
			Created: time.Now().Add(-24 * time.Hour),
			Expiry:  time.Now().Add(365 * 24 * time.Hour),
		},
	}
	mgr.SetProvider(mock)

	ns := "test-ns"
	// Start empty, create secret without license.polar key
	client := fake.NewSimpleClientset()

	sw := NewSecretWatcher(client, ns, mgr, WatcherConfig{
		WatchInterval:    5 * time.Minute,
		DebounceInterval: 10 * time.Millisecond,
	}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go sw.Start(ctx)

	// Wait for watch, then create secret with empty data
	time.Sleep(200 * time.Millisecond)
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      secretName,
			Namespace: ns,
		},
		Data: map[string][]byte{}, // no secretKeyLicense key
	}
	_, err := client.CoreV1().Secrets(ns).Create(ctx, secret, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create secret: %v", err)
	}

	// Wait for Added event with empty data -> ReloadFromBytes(nil) -> StateNoLicense
	time.Sleep(500 * time.Millisecond)
	cancel()
	sw.Stop()

	if mgr.State() != StateNoLicense {
		t.Errorf("state = %q, want %q (empty secret data)", mgr.State(), StateNoLicense)
	}
}

func TestSecretWatcher_ContextCancel_CleanShutdown(t *testing.T) {
	client := fake.NewSimpleClientset()
	mgr := NewLicenseManager("/nonexistent", ModeStandalone, EncryptionConfig{}, nil)

	sw := NewSecretWatcher(client, "test-ns", mgr, WatcherConfig{
		WatchInterval:    5 * time.Minute,
		DebounceInterval: 10 * time.Millisecond,
	}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	go sw.Start(ctx)

	time.Sleep(100 * time.Millisecond)
	cancel()

	// Stop should return promptly (not hang)
	done := make(chan struct{})
	go func() {
		sw.Stop()
		close(done)
	}()

	select {
	case <-done:
		// good
	case <-time.After(3 * time.Second):
		t.Fatal("Stop() did not return within 3s after context cancel")
	}
}

func TestSecretWatcher_Debounce_CoalescesEvents(t *testing.T) {
	mgr := NewLicenseManager("/nonexistent", ModeStandalone, EncryptionConfig{}, nil)

	var parseCalls atomic.Int32
	mock := &trackingProvider{
		result: &LicenseData{
			ID:      "debounce-test",
			Plan:    PlanServerStd,
			Created: time.Now().Add(-24 * time.Hour),
			Expiry:  time.Now().Add(365 * 24 * time.Hour),
		},
		calls: &parseCalls,
	}
	mgr.SetProvider(mock)

	ns := "test-ns"
	client := fake.NewSimpleClientset()

	sw := NewSecretWatcher(client, ns, mgr, WatcherConfig{
		WatchInterval:    5 * time.Minute,
		DebounceInterval: 200 * time.Millisecond, // longer debounce to test coalescing
	}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go sw.Start(ctx)

	// Wait for watch, then create initial secret
	time.Sleep(200 * time.Millisecond)
	secret := newTestSecret(ns, []byte("v1"))
	_, _ = client.CoreV1().Secrets(ns).Create(ctx, secret, metav1.CreateOptions{})

	// Wait for initial event
	time.Sleep(500 * time.Millisecond)
	initialCalls := parseCalls.Load()

	// Rapid updates: fake clientset fires events for each update
	for i := 0; i < 5; i++ {
		secret.Data[secretKeyLicense] = []byte(fmt.Sprintf("v%d", i+2))
		_, _ = client.CoreV1().Secrets(ns).Update(ctx, secret, metav1.UpdateOptions{})
		time.Sleep(20 * time.Millisecond) // faster than debounce
	}

	// Wait for debounce to settle
	time.Sleep(500 * time.Millisecond)
	finalCalls := parseCalls.Load()

	cancel()
	sw.Stop()

	// After 5 rapid updates, debounce should coalesce to significantly fewer calls
	updateCalls := finalCalls - initialCalls
	if updateCalls >= 5 {
		t.Errorf("debounce did not coalesce: %d parse calls for 5 rapid updates", updateCalls)
	}
}

// trackingProvider counts Parse calls atomically.
type trackingProvider struct {
	result *LicenseData
	calls  *atomic.Int32
	mu     sync.Mutex
}

// Parse returns the canned result; a TTL 0 license without a HWID is bound to the test
// machine, as in mockProvider.Parse.
func (tp *trackingProvider) Parse(_ []byte) (*LicenseData, error) {
	tp.calls.Add(1)
	tp.mu.Lock()
	defer tp.mu.Unlock()
	if tp.result != nil && tp.result.TTL == 0 && tp.result.HWID == "" {
		bound := *tp.result
		bound.HWID = testHWID
		return &bound, nil
	}
	return tp.result, nil
}
