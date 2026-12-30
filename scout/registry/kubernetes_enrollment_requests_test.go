// kubernetes_enrollment_requests_test.go: tokens made outside the hub — what is
// accepted, what is refused and why, that every replica may take the same
// request, that nothing but a request is deleted, and that the token stays out
// of the log.
package registry

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	k8stesting "k8s.io/client-go/testing"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

const requestedToken = "7f3c9a51e2d84b06a1c5f7e9b3d2084c6e8f1a2b3c4d5e6f"

var requestNow = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

func enrollmentRequestSecret(name string, change func(*corev1.Secret)) *corev1.Secret {
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: "vorp-system", UID: types.UID("uid-" + name),
			Labels:            map[string]string{enrollmentRequestLabel: "true"},
			CreationTimestamp: metav1.NewTime(requestNow.Add(-time.Minute)),
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{requestTokenKey: []byte(requestedToken + "\n")},
	}
	if change != nil {
		change(secret)
	}
	return secret
}

// requestLog is the log file of one receiver.
type requestLog string

func (l requestLog) String() string {
	contents, err := os.ReadFile(string(l))
	if err != nil {
		return "unreadable log: " + err.Error()
	}
	return string(contents)
}

func newRequestReceiver(t *testing.T, store *KubernetesStore) (*EnrollmentRequestReceiver, requestLog) {
	t.Helper()
	lines := requestLog(filepath.Join(t.TempDir(), "log"))
	logger, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelDebug, Format: "json", Output: string(lines)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	receiver, err := NewEnrollmentRequestReceiver(store, EnrollmentRequestLimits{MaxTTL: 24 * time.Hour, MaxInstallations: 50}, time.Millisecond, logger)
	if err != nil {
		t.Fatal(err)
	}
	return receiver, lines
}

func createSecret(t *testing.T, store *KubernetesStore, secret *corev1.Secret) {
	t.Helper()
	if _, err := store.secrets.Create(context.Background(), secret, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
}

func secretExists(t *testing.T, store *KubernetesStore, name string) bool {
	t.Helper()
	_, err := store.secrets.Get(context.Background(), name, metav1.GetOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		t.Fatal(err)
	}
	return err == nil
}

func onlyToken(t *testing.T, store *KubernetesStore) EnrollmentTokenInfo {
	t.Helper()
	page, err := store.ListEnrollmentTokens(context.Background(), 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Tokens) != 1 || page.Skipped != 0 {
		t.Fatalf("tokens = %+v, skipped %d, want one", page.Tokens, page.Skipped)
	}
	return page.Tokens[0]
}

func TestEnrollmentRequest_BecomesAnOrdinaryTokenAndIsDeleted(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	store.now = func() time.Time { return requestNow }
	receiver, lines := newRequestReceiver(t, store)
	createSecret(t, store, enrollmentRequestSecret("enroll-abc12", nil))
	if _, err := receiver.receivePresent(context.Background()); err != nil {
		t.Fatal(err)
	}
	if secretExists(t, store, "enroll-abc12") {
		t.Fatal("the accepted request was not deleted")
	}
	token := onlyToken(t, store)
	if token.CreatedBy != "enrollment request enroll-abc12" || token.MaxInstallations != 1 || token.Kind != EnrollmentTokenKindStandard ||
		!token.ExpiresAt.Equal(requestNow.Add(59*time.Minute)) {
		t.Fatalf("token = %+v; want one installation, an hour from the request's creation", token)
	}
	ctx := context.Background()
	authorization, err := store.AuthorizeEnrollment(ctx, requestedToken, "installation-identity-0001", "fingerprint")
	if err != nil || authorization.TokenID != token.ID {
		t.Fatalf("authorize = %+v, %v", authorization, err)
	}
	if _, err := store.AuthorizeEnrollment(ctx, requestedToken, "installation-identity-0001", "fingerprint"); err != nil {
		t.Fatalf("a retry of the same installation: %v", err)
	}
	if _, err := store.AuthorizeEnrollment(ctx, requestedToken, "installation-identity-0002", "fingerprint"); !errors.Is(err, ErrEnrollmentTokenExhausted) {
		t.Fatalf("a second installation: %v", err)
	}
	if err := store.RevokeEnrollmentToken(ctx, token.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AuthorizeEnrollment(ctx, requestedToken, "installation-identity-0001", "fingerprint"); !errors.Is(err, ErrInvalidEnrollmentToken) {
		t.Fatalf("after revoke: %v", err)
	}
	if !strings.Contains(lines.String(), "Enrollment request accepted") || !strings.Contains(lines.String(), token.ID) || !strings.Contains(lines.String(), "enroll-abc12") {
		t.Fatalf("log = %s", lines)
	}
	if strings.Contains(lines.String(), requestedToken) {
		t.Fatal("the token is in the log")
	}
}

func TestEnrollmentRequest_TakesItsExpiryAndLimit(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	store.now = func() time.Time { return requestNow }
	receiver, _ := newRequestReceiver(t, store)
	createSecret(t, store, enrollmentRequestSecret("enroll-x", func(secret *corev1.Secret) {
		secret.Annotations = map[string]string{requestTTLAnnotation: "24h", requestLimitAnnotation: "50"}
	}))
	if _, err := receiver.receivePresent(context.Background()); err != nil {
		t.Fatal(err)
	}
	if token := onlyToken(t, store); token.MaxInstallations != 50 || !token.ExpiresAt.Equal(requestNow.Add(24*time.Hour-time.Minute)) {
		t.Fatalf("token = %+v", token)
	}
	// The usual cleanup removes the record after its expiry.
	store.now = func() time.Time { return requestNow.Add(24 * time.Hour) }
	if removed, err := store.CleanupExpiredEnrollmentTokens(context.Background(), 10); err != nil || removed != 1 {
		t.Fatalf("cleanup = %d, %v", removed, err)
	}
}

// openssl rand -base64 64 breaks the line inside the token; hub and agent read
// it the same way.
func TestEnrollmentRequest_TakesATokenOfTwoLines(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	store.now = func() time.Time { return requestNow }
	receiver, _ := newRequestReceiver(t, store)
	token := strings.Repeat("Ab+/", 16) + "\n" + strings.Repeat("Ab+/", 6)
	createSecret(t, store, enrollmentRequestSecret("enroll-x", func(secret *corev1.Secret) {
		secret.Data[requestTokenKey] = []byte(token + "\n")
	}))
	if _, err := receiver.receivePresent(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AuthorizeEnrollment(context.Background(), token, "installation-identity-0001", "fingerprint"); err != nil {
		t.Fatal(err)
	}
}

func TestEnrollmentRequest_DefaultExpiryStaysWithinTheHubsMaximum(t *testing.T) {
	request, err := parseEnrollmentRequest(enrollmentRequestSecret("enroll-x", nil), EnrollmentRequestLimits{MaxTTL: 30 * time.Minute, MaxInstallations: 1}, requestNow)
	if err != nil || !request.expiresAt.Equal(requestNow.Add(29*time.Minute)) {
		t.Fatalf("request = %v, %v", request.expiresAt, err)
	}
}

func TestEnrollmentRequest_RefusalsAreDeletedAndSayWhy(t *testing.T) {
	annotate := func(key, value string) func(*corev1.Secret) {
		return func(secret *corev1.Secret) { secret.Annotations = map[string]string{key: value} }
	}
	token := func(value string) func(*corev1.Secret) {
		return func(secret *corev1.Secret) { secret.Data = map[string][]byte{requestTokenKey: []byte(value)} }
	}
	for name, tc := range map[string]struct {
		change func(*corev1.Secret)
		want   string
	}{
		"another type":          {func(s *corev1.Secret) { s.Type = corev1.SecretTypeServiceAccountToken }, "type must be Opaque"},
		"a finalizer":           {func(s *corev1.Secret) { s.Finalizers = []string{"example.com/hold"} }, "no finalizers"},
		"a token record":        {func(s *corev1.Secret) { s.Labels[enrollmentTokenLabel] = "true" }, "no label"},
		"no token":              {func(s *corev1.Secret) { s.Data = nil }, "must hold the key"},
		"another key":           {func(s *corev1.Secret) { s.Data["ca.crt"] = []byte("x") }, "must hold the key"},
		"short token":           {token(strings.Repeat("a", 31)), "32 to 256"},
		"long token":            {token(strings.Repeat("a", 257)), "32 to 256"},
		"not text":              {token(strings.Repeat("\xff", 40)), "of text"},
		"the hub's own form":    {token("v1." + strings.Repeat("a", 40)), "must not start with"},
		"ttl above the maximum": {annotate(requestTTLAnnotation, "25h"), "annotation agents.vortilis.com/ttl"},
		"ttl below a minute":    {annotate(requestTTLAnnotation, "59s"), "annotation agents.vortilis.com/ttl"},
		"ttl in two parts":      {annotate(requestTTLAnnotation, "1h30m"), "annotation agents.vortilis.com/ttl"},
		"ttl not a duration":    {annotate(requestTTLAnnotation, "soon"), "annotation agents.vortilis.com/ttl"},
		"empty ttl":             {annotate(requestTTLAnnotation, ""), "annotation agents.vortilis.com/ttl"},
		"too many":              {annotate(requestLimitAnnotation, "51"), "annotation agents.vortilis.com/installations"},
		"none":                  {annotate(requestLimitAnnotation, "0"), "annotation agents.vortilis.com/installations"},
		"signed number":         {annotate(requestLimitAnnotation, "+5"), "annotation agents.vortilis.com/installations"},
		"already expired": {func(s *corev1.Secret) {
			s.CreationTimestamp = metav1.NewTime(requestNow.Add(-time.Hour))
		}, "before the hub read it"},
	} {
		t.Run(name, func(t *testing.T) {
			store, _, _ := newFakeKubernetesStore(t)
			store.now = func() time.Time { return requestNow }
			receiver, lines := newRequestReceiver(t, store)
			secret := enrollmentRequestSecret("enroll-bad", tc.change)
			createSecret(t, store, secret)
			if _, err := receiver.receivePresent(context.Background()); err != nil {
				t.Fatal(err)
			}
			if secretExists(t, store, "enroll-bad") {
				t.Fatal("the refused request was not deleted")
			}
			page, err := store.ListEnrollmentTokens(context.Background(), 10, "")
			if err != nil || len(page.Tokens) != 0 {
				t.Fatalf("tokens = %+v, %v", page.Tokens, err)
			}
			if !strings.Contains(lines.String(), "Enrollment request refused") || !strings.Contains(lines.String(), tc.want) {
				t.Fatalf("log = %s, want %q", lines, tc.want)
			}
			if value := strings.TrimSpace(string(secret.Data[requestTokenKey])); value != "" && strings.Contains(lines.String(), value) {
				t.Fatal("the token is in the log")
			}
		})
	}
}

func TestEnrollmentRequest_LeavesEveryOtherSecretAlone(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	store.now = func() time.Time { return requestNow }
	receiver, _ := newRequestReceiver(t, store)
	// The label on an agent's credentials, and a request being deleted by
	// someone else.
	createSecret(t, store, enrollmentRequestSecret(accessCredentialSecretPrefix+"cluster", nil))
	createSecret(t, store, enrollmentRequestSecret("enroll-going", func(secret *corev1.Secret) {
		deleted := metav1.NewTime(requestNow)
		secret.DeletionTimestamp, secret.Finalizers = &deleted, []string{"example.com/hold"}
	}))
	createSecret(t, store, enrollmentRequestSecret("enroll-unlabeled", func(secret *corev1.Secret) { secret.Labels = nil }))
	if _, err := receiver.receivePresent(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := receiver.take(context.Background(), "enroll-unlabeled"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{accessCredentialSecretPrefix + "cluster", "enroll-going", "enroll-unlabeled"} {
		if !secretExists(t, store, name) {
			t.Fatalf("%s was deleted", name)
		}
	}
	if page, err := store.ListEnrollmentTokens(context.Background(), 10, ""); err != nil || len(page.Tokens) != 0 {
		t.Fatalf("tokens = %+v, %v", page.Tokens, err)
	}
}

// A replica stopped after the record and before the deletion: the next one
// finishes the request, and what the token already registered stays counted.
func TestEnrollmentRequest_IsFinishedByAnotherReplica(t *testing.T) {
	store, _, kube := newFakeKubernetesStore(t)
	store.now = func() time.Time { return requestNow }
	receiver, lines := newRequestReceiver(t, store)
	createSecret(t, store, enrollmentRequestSecret("enroll-abc12", nil))
	failing := true
	kube.PrependReactor("delete", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		if failing {
			return true, nil, fmt.Errorf("the API server went away")
		}
		return false, nil, nil
	})
	if _, err := receiver.receivePresent(context.Background()); err == nil {
		t.Fatal("a failed deletion must be retried")
	}
	if _, err := store.AuthorizeEnrollment(context.Background(), requestedToken, "installation-identity-0001", "fingerprint"); err != nil {
		t.Fatal(err)
	}
	failing = false
	if _, err := receiver.receivePresent(context.Background()); err != nil {
		t.Fatal(err)
	}
	if secretExists(t, store, "enroll-abc12") {
		t.Fatal("the request is still there")
	}
	if token := onlyToken(t, store); token.UsedInstallations != 1 {
		t.Fatalf("token = %+v", token)
	}
	if count := strings.Count(lines.String(), "Enrollment request accepted"); count != 1 {
		t.Fatalf("accepted %d times in the log", count)
	}
	if strings.Contains(lines.String(), "repeats a token") {
		t.Fatalf("its own token was reported as another request's: %s", lines)
	}
}

func TestEnrollmentRequest_RepeatedTokenKeepsItsFirstTerms(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	store.now = func() time.Time { return requestNow }
	receiver, lines := newRequestReceiver(t, store)
	createSecret(t, store, enrollmentRequestSecret("enroll-first", nil))
	if _, err := receiver.receivePresent(context.Background()); err != nil {
		t.Fatal(err)
	}
	createSecret(t, store, enrollmentRequestSecret("enroll-second", func(secret *corev1.Secret) {
		secret.Annotations = map[string]string{requestLimitAnnotation: "50"}
	}))
	if _, err := receiver.receivePresent(context.Background()); err != nil {
		t.Fatal(err)
	}
	if token := onlyToken(t, store); token.MaxInstallations != 1 || token.CreatedBy != "enrollment request enroll-first" {
		t.Fatalf("token = %+v", token)
	}
	if secretExists(t, store, "enroll-second") || !strings.Contains(lines.String(), "repeats a token") {
		t.Fatalf("log = %s", lines)
	}
}

// Three replicas watch one namespace: every request ends as one token, whoever
// takes it, those created before the start and those created after it.
func TestEnrollmentRequest_ReplicasShareTheWork(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	store.now = func() time.Time { return requestNow }
	const present, later = 5, 20
	request := func(index int) *corev1.Secret {
		return enrollmentRequestSecret(fmt.Sprintf("enroll-%03d", index), func(secret *corev1.Secret) {
			secret.Data[requestTokenKey] = fmt.Appendf(nil, "%s%03d", requestedToken, index)
		})
	}
	for index := range present {
		createSecret(t, store, request(index))
	}
	ctx, cancel := context.WithCancel(context.Background())
	logs := make([]requestLog, 3)
	var running sync.WaitGroup
	for replica := range logs {
		receiver, lines := newRequestReceiver(t, store)
		logs[replica] = lines
		running.Go(func() {
			if err := receiver.Run(ctx); !errors.Is(err, context.Canceled) {
				t.Errorf("Run() = %v", err)
			}
		})
	}
	for index := present; index < present+later; index++ {
		createSecret(t, store, request(index))
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		left, err := store.secrets.List(ctx, metav1.ListOptions{LabelSelector: enrollmentRequestLabel + "=true"})
		if err != nil {
			t.Fatal(err)
		}
		if len(left.Items) == 0 {
			break
		}
		// A request made between a replica's list and its watch is nobody's
		// change later: the watch must start at the list's version.
		if time.Now().After(deadline) {
			t.Fatalf("%d requests left", len(left.Items))
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	running.Wait()
	page, err := store.ListEnrollmentTokens(context.Background(), 100, "")
	if err != nil || len(page.Tokens) != present+later || page.Skipped != 0 {
		t.Fatalf("%d tokens, %d skipped, %v", len(page.Tokens), page.Skipped, err)
	}
	accepted := 0
	for _, lines := range logs {
		accepted += strings.Count(lines.String(), "Enrollment request accepted")
	}
	if accepted != present+later {
		t.Fatalf("accepted %d times in the logs, want %d", accepted, present+later)
	}
}

// A failure is retried and logged once while it lasts.
func TestEnrollmentRequest_FailureIsRetriedAndLoggedOnce(t *testing.T) {
	store, _, kube := newFakeKubernetesStore(t)
	store.now = func() time.Time { return requestNow }
	receiver, lines := newRequestReceiver(t, store)
	createSecret(t, store, enrollmentRequestSecret("enroll-abc12", nil))
	var mu sync.Mutex
	failures := 0
	kube.PrependReactor("list", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		mu.Lock()
		defer mu.Unlock()
		if failures < 3 {
			failures++
			return true, nil, fmt.Errorf("the API server went away")
		}
		return false, nil, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- receiver.Run(ctx) }()
	deadline := time.Now().Add(10 * time.Second)
	for secretExists(t, store, "enroll-abc12") {
		if time.Now().After(deadline) {
			t.Fatal("the request was not accepted after the failures")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	if count := strings.Count(lines.String(), "retrying"); count != 1 {
		t.Fatalf("logged %d times: %s", count, lines)
	}
}
