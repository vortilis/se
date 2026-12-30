// store_test.go covers the Store against a fake API: a change creates the
// Secret and is served at once, a conflicting write is retried from a fresh
// read, an unreadable stored list adds nothing and is not written over, and
// the read loop follows a Secret written or deleted elsewhere and returns on
// cancel without leaving goroutines; publications only go forward by
// resourceVersion; allowInternal is served only with the setting, which loads
// strictly; the Artifact Hub switch lives in a key of its own, written beside
// an unreadable list and kept by the list's changes.
package helmsources

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.uber.org/goleak"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/core/helm/sources"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

const namespace = "vorp-system"

var testOptions = Options{WatchRetryMin: 10 * time.Millisecond, WatchRetryMax: 50 * time.Millisecond, WriteTimeout: 2 * time.Second}

func newTestStore(t *testing.T, cs *fake.Clientset) *Store {
	t.Helper()
	store, err := NewStore(cs, namespace, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func storedSecret(data string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: SecretName, Namespace: namespace},
		Data:       map[string][]byte{DataKey: []byte(data)},
	}
}

func TestSaveCreatesTheSecretAndServesTheChange(t *testing.T) {
	cs := fake.NewClientset()
	options := testOptions
	options.AllowInternal = true
	store, err := NewStore(cs, namespace, options)
	if err != nil {
		t.Fatal(err)
	}
	err = store.Save(t.Context(), Change{
		Entry:       Entry{Name: "private", Kind: sources.KindHTTP, URL: "http://charts.svc", AllowInternal: true, Username: "u", Password: "p"},
		SetPassword: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	got := store.Sources()
	if len(got) != 1 || got[0].Origin != Origin || got[0].Password != "p" || !got[0].AllowInternal {
		t.Fatalf("served: %+v", got)
	}
	secret, err := cs.CoreV1().Secrets(namespace).Get(t.Context(), SecretName, metav1.GetOptions{})
	if err != nil || secret.Labels["app.kubernetes.io/managed-by"] == "" {
		t.Fatalf("stored: %+v %v", secret, err)
	}

	if err := store.Remove(t.Context(), "private"); err != nil || len(store.Sources()) != 0 {
		t.Fatalf("remove: %v %+v", err, store.Sources())
	}
	if err := store.Remove(t.Context(), "private"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("removing it again: %v", err)
	}
}

func TestAConflictIsRetriedFromAFreshRead(t *testing.T) {
	cs := fake.NewClientset(storedSecret(`{"sources":[{"name":"a","kind":"http","url":"https://a.example.com"}]}`))
	conflicts := 1
	cs.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
		if conflicts > 0 {
			conflicts--
			// Another replica added b between our Get and Update.
			_ = cs.Tracker().Update(schema.GroupVersionResource{Version: "v1", Resource: "secrets"},
				storedSecret(`{"sources":[{"name":"a","kind":"http","url":"https://a.example.com"},{"name":"b","kind":"http","url":"https://b.example.com"}]}`), namespace)
			return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, SecretName, errors.New("changed"))
		}
		return false, nil, nil
	})
	store := newTestStore(t, cs)
	if err := store.Save(t.Context(), Change{Entry: entry("c", "https://c.example.com")}); err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, source := range store.Sources() {
		names = append(names, source.Name)
	}
	if len(names) != 3 || names[1] != "b" || names[2] != "c" {
		t.Fatalf("the other replica's change was lost: %v", names)
	}
}

func TestAnUnreadableListAddsNothingAndIsNotWrittenOver(t *testing.T) {
	cs := fake.NewClientset(storedSecret(`{"sources":[{"name":"a","kind":"git","url":"https://a.example.com"}]}`))
	store := newTestStore(t, cs)
	if err := store.load(t.Context()); err != nil {
		t.Fatal(err)
	}
	listing := store.List()
	if !listing.Loaded || !errors.Is(listing.Err, ErrUnreadable) || len(store.Sources()) != 0 {
		t.Fatalf("%+v %+v", listing, store.Sources())
	}
	if err := store.Save(t.Context(), Change{Entry: entry("b", "https://b.example.com")}); !errors.Is(err, ErrUnreadable) {
		t.Fatalf("written over: %v", err)
	}
}

func TestArtifactHubSwitchKeepsItsOwnKey(t *testing.T) {
	// The list is unreadable: the switch is written anyway, and the list is
	// left as it is.
	broken := `{"sources":[{"name":"a","kind":"git","url":"https://a.example.com"}]}`
	cs := fake.NewClientset(storedSecret(broken))
	store := newTestStore(t, cs)
	if store.ArtifactHub() {
		t.Fatal("off before the first read")
	}
	if err := store.SetArtifactHub(t.Context(), true); err != nil || !store.ArtifactHub() {
		t.Fatalf("on: %v %v", err, store.ArtifactHub())
	}
	secret, err := cs.CoreV1().Secrets(namespace).Get(t.Context(), SecretName, metav1.GetOptions{})
	if err != nil || string(secret.Data[DataKey]) != broken || string(secret.Data[ArtifactHubKey]) != "true" {
		t.Fatalf("stored: %v %v", secret.Data, err)
	}
	// A change of the list keeps the switch.
	fixed := newTestStore(t, fake.NewClientset())
	if err := fixed.SetArtifactHub(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if err := fixed.Save(t.Context(), Change{Entry: entry("b", "https://b.example.com")}); err != nil || !fixed.ArtifactHub() || len(fixed.Sources()) != 1 {
		t.Fatalf("after a save: %v %v %+v", err, fixed.ArtifactHub(), fixed.Sources())
	}
	if err := fixed.SetArtifactHub(t.Context(), false); err != nil || fixed.ArtifactHub() || len(fixed.Sources()) != 1 {
		t.Fatalf("off: %v %v %+v", err, fixed.ArtifactHub(), fixed.Sources())
	}
}

func TestRunFollowsChangesMadeElsewhere(t *testing.T) {
	cs := fake.NewClientset()
	store := newTestStore(t, cs)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		store.Run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()
	waitFor(t, func() bool { return store.List().Loaded })

	secrets := cs.CoreV1().Secrets(namespace)
	if _, err := secrets.Create(t.Context(), storedSecret(`{"sources":[{"name":"a","kind":"http","url":"https://a.example.com"}]}`), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return len(store.Sources()) == 1 })
	if err := secrets.Delete(t.Context(), SecretName, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return len(store.Sources()) == 0 })
}

func withRV(secret *corev1.Secret, rv string) *corev1.Secret {
	secret.ResourceVersion = rv
	return secret
}

func TestPublicationsGoForwardOnly(t *testing.T) {
	store := newTestStore(t, fake.NewClientset())
	two := `{"sources":[{"name":"a","kind":"http","url":"https://a.example.com"},{"name":"b","kind":"http","url":"https://b.example.com"}]}`
	one := `{"sources":[{"name":"a","kind":"http","url":"https://a.example.com"}]}`
	store.publish(withRV(storedSecret(two), "10"), "")
	// A watch event older than a local write already applied is dropped.
	store.publish(withRV(storedSecret(one), "9"), "")
	if len(store.Sources()) != 2 {
		t.Fatalf("an older state replaced a newer one: %+v", store.Sources())
	}
	// The deletion of an earlier incarnation, overtaken by a Create, too.
	store.publish(nil, "8")
	if len(store.Sources()) != 2 {
		t.Fatal("an old deletion emptied the list")
	}
	store.publish(withRV(storedSecret(one), "11"), "")
	if len(store.Sources()) != 1 {
		t.Fatal("a newer state was dropped")
	}
	store.publish(nil, "12")
	if listing := store.List(); !listing.Loaded || len(listing.Entries) != 0 {
		t.Fatalf("a newer deletion was dropped: %+v", listing)
	}
}

func TestAllowInternalNeedsTheSetting(t *testing.T) {
	data := `{"sources":[{"name":"lan","kind":"http","url":"http://charts.svc","allowInternal":true}]}`
	off := newTestStore(t, fake.NewClientset())
	off.publish(storedSecret(data), "")
	if off.Sources()[0].AllowInternal || !off.List().Entries[0].AllowInternal {
		t.Fatalf("without the setting the mark is kept on record but not served: %+v", off.Sources())
	}
	options := testOptions
	options.AllowInternal = true
	on, err := NewStore(fake.NewClientset(), namespace, options)
	if err != nil {
		t.Fatal(err)
	}
	on.publish(storedSecret(data), "")
	if !on.Sources()[0].AllowInternal {
		t.Fatal("with the setting the mark is served")
	}
}

func TestLoadConfig(t *testing.T) {
	env := func(values map[string]string) config.EnvSource {
		return func(key string) (string, bool) { v, ok := values[key]; return v, ok }
	}
	if cfg, err := LoadConfig(env(nil)); err != nil || cfg.AllowInternal {
		t.Fatalf("default: %+v %v", cfg, err)
	}
	if cfg, err := LoadConfig(env(map[string]string{EnvAllowInternal: "true"})); err != nil || !cfg.AllowInternal {
		t.Fatalf("on: %+v %v", cfg, err)
	}
	if _, err := LoadConfig(env(map[string]string{EnvAllowInternal: "maybe"})); err == nil {
		t.Fatal("a malformed value accepted")
	}
	rows := Config{AllowInternal: true}.AdminVariables(env(map[string]string{EnvAllowInternal: "true"}))
	if len(rows) != 1 || rows[0].Var.Name != EnvAllowInternal || rows[0].Value != "true" {
		t.Fatalf("row: %+v", rows)
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
