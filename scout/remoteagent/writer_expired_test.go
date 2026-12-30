// writer_expired_test.go verifies the writer for an identity whose certificate
// expired: it renews by proving its key, falls back to the
// enrollment token only for an older hub or a refusal, retries transport
// failures as they are, and reports each state once as an Event on its Pod.
package remoteagent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// expiredWriter is a writer harness whose persisted identity expired an hour
// ago, with a scripted renewal after expiry and Events on Pod "agent-0".
type expiredWriter struct {
	*writerHarness
	writer *credentialWriter
	kube   *fake.Clientset

	mu         sync.Mutex
	renewErrs  []error
	renewCalls int
	renewedTo  identity
}

func newExpiredWriter(t *testing.T) *expiredWriter {
	t.Helper()
	expired := writerTestIdentity(1, "expired")
	expired.CertificateExpires = time.Now().Add(-time.Hour)
	expired.CertificateRenewAfter = time.Now().Add(-2 * time.Hour)
	h := newWriterHarness(expired)
	e := &expiredWriter{writerHarness: h, kube: fake.NewSimpleClientset(), renewedTo: writerTestIdentity(1, "renewed")}
	e.writer = h.writer(t)
	e.writer.events = newIdentityEvents(e.kube, "agent", "agent-0", time.Now, time.Second, e.writer.logger)
	e.writer.renewExpired = func(_ context.Context, current identity) (identity, error) {
		h.record("renewExpired")
		e.mu.Lock()
		err := nextErr(e.renewErrs, e.renewCalls, nil)
		e.renewCalls++
		e.mu.Unlock()
		if err != nil {
			return identity{}, err
		}
		if !current.expiredRenewable(time.Now()) {
			return identity{}, errors.New("renewal after expiry called for a current identity")
		}
		h.mu.Lock()
		h.persisted = e.renewedTo
		h.mu.Unlock()
		return e.renewedTo, nil
	}
	return e
}

func (e *expiredWriter) events(t *testing.T, reason string) int {
	t.Helper()
	list, err := e.kube.CoreV1().Events("agent").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, event := range list.Items {
		if event.Reason != reason {
			continue
		}
		if event.InvolvedObject.Kind != "Pod" || event.InvolvedObject.Name != "agent-0" || event.InvolvedObject.Namespace != "agent" {
			t.Fatalf("event %s is attached to %#v", reason, event.InvolvedObject)
		}
		count++
	}
	return count
}

// The expired identity is renewed by its key and published; the token is
// not touched.
func TestWriterRenewsAnExpiredIdentityWithoutTheToken(t *testing.T) {
	e := newExpiredWriter(t)
	stop := startWriter(t, e.writer)
	defer stop()

	if published := awaitPublish(t, e.writerHarness); string(published.CertificatePEM) != "renewed" {
		t.Fatalf("published with %#v, want the renewed identity", published)
	}
	if e.count("renewExpired") != 1 || e.count("bootstrap") != 0 || len(e.wakes) != 1 {
		t.Fatalf("renewExpired=%d bootstrap=%d wakes=%d, want 1/0/1", e.count("renewExpired"), e.count("bootstrap"), len(e.wakes))
	}
	if e.events(t, eventReasonCertificateExpired) != 1 || e.events(t, eventReasonRenewedAfterExpiry) != 1 || e.events(t, eventReasonRecoveryRequired) != 0 {
		t.Fatal("expected one expiry and one renewal Event")
	}
}

// A hub without the call leaves the token as the only way.
func TestWriterFallsBackToTheTokenOnAnOlderHub(t *testing.T) {
	e := newExpiredWriter(t)
	e.renewErrs = []error{status.Error(codes.Unimplemented, "unknown method RenewExpiredCertificate")}
	e.bootstraps = []identity{writerTestIdentity(2, "recovered")}
	stop := startWriter(t, e.writer)
	defer stop()

	if published := awaitPublish(t, e.writerHarness); published.LifecycleGeneration != 2 {
		t.Fatalf("published with generation %d, want the token's recovery", published.LifecycleGeneration)
	}
	if e.count("bootstrap") != 1 || e.events(t, eventReasonRecoveryRequired) != 0 {
		t.Fatalf("bootstrap=%d recovery Events=%d, want 1/0", e.count("bootstrap"), e.events(t, eventReasonRecoveryRequired))
	}
}

// A refusal is reported once per reason, however often the writer
// retries, and the token — an administrator's recovery token — gets its turn
// on every attempt.
func TestWriterReportsARefusalOnceAndTriesTheToken(t *testing.T) {
	e := newExpiredWriter(t)
	// Wrapped as the client wraps it; the Event must carry the hub's own text.
	refusal := fmt.Errorf("renew expired remote-agent certificate: %w",
		status.Error(codes.FailedPrecondition, "agent access was revoked; explicit recovery is required"))
	e.renewErrs = []error{refusal, refusal, refusal}
	invalidToken := status.Error(codes.Unauthenticated, "enrollment token is invalid")
	e.bootstrapErrs = []error{invalidToken, invalidToken}
	e.bootstraps = []identity{writerTestIdentity(2, "recovered")}
	stop := startWriter(t, e.writer)
	defer stop()

	if published := awaitPublish(t, e.writerHarness); published.LifecycleGeneration != 2 {
		t.Fatalf("published with generation %d, want the recovery token's identity", published.LifecycleGeneration)
	}
	if e.count("bootstrap") != 3 || e.count("renewExpired") != 3 {
		t.Fatalf("bootstrap=%d renewExpired=%d, want 3/3", e.count("bootstrap"), e.count("renewExpired"))
	}
	if got := e.events(t, eventReasonRecoveryRequired); got != 1 {
		t.Fatalf("recovery-required Events = %d, want 1", got)
	}
	list, err := e.kube.CoreV1().Events("agent").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range list.Items {
		if event.Reason != eventReasonRecoveryRequired {
			continue
		}
		if !strings.Contains(event.Message, ": agent access was revoked; explicit recovery is required.") || strings.Contains(event.Message, "rpc error") {
			t.Fatalf("recovery-required Event message = %q, want the hub's own reason", event.Message)
		}
	}
}

// A transport failure is retried as it is; the token would fail the
// same way and a reusable one must not be spent on an unreachable hub.
func TestWriterRetriesAnUnreachableHubWithoutTheToken(t *testing.T) {
	e := newExpiredWriter(t)
	unreachable := status.Error(codes.Unavailable, "connection refused")
	e.renewErrs = []error{unreachable, unreachable}
	stop := startWriter(t, e.writer)
	defer stop()

	if published := awaitPublish(t, e.writerHarness); string(published.CertificatePEM) != "renewed" {
		t.Fatalf("published with %#v, want the renewed identity", published)
	}
	if e.count("renewExpired") != 3 || e.count("bootstrap") != 0 {
		t.Fatalf("renewExpired=%d bootstrap=%d, want 3/0", e.count("renewExpired"), e.count("bootstrap"))
	}
	if e.events(t, eventReasonCertificateExpired) != 1 {
		t.Fatal("the expiry was reported more than once across retries")
	}
}

// A certificate that expires while its ordinary renewal keeps failing must not
// keep the writer retrying that renewal — the hub rejects an expired client
// certificate in the handshake with an error that is not a recovery signal. The
// writer starts over and renews after expiry.
func TestWriterSwitchesToRenewalAfterExpiryWhenTheCertificateExpiresMidTenure(t *testing.T) {
	e := newExpiredWriter(t)
	expiring := writerTestIdentity(1, "expiring")
	expiring.CertificateExpires = time.Now().Add(300 * time.Millisecond)
	e.mu.Lock()
	e.persisted = expiring
	e.mu.Unlock()
	e.deadline = func(identity) time.Time { return time.Now() }
	// The ordinary renewal (the harness's renew) fails the way the hub refuses
	// an expired client certificate; the renewal after expiry succeeds.
	unreachable := status.Error(codes.Unavailable, "connection error: remote error: tls: expired certificate")
	ordinary := make([]error, 1000)
	for index := range ordinary {
		ordinary[index] = unreachable
	}
	e.writerHarness.mu.Lock()
	e.writerHarness.renewErrs = ordinary
	e.writerHarness.mu.Unlock()
	stop := startWriter(t, e.writer)
	defer stop()

	deadline := time.After(5 * time.Second)
	for {
		select {
		case published := <-e.published:
			if string(published.CertificatePEM) != "renewed" {
				continue
			}
			if e.count("renewExpired") != 1 || e.count("bootstrap") != 0 {
				t.Fatalf("renewExpired=%d bootstrap=%d, want 1/0", e.count("renewExpired"), e.count("bootstrap"))
			}
			if e.events(t, eventReasonCertificateExpired) != 1 {
				t.Fatal("the expiry was not reported")
			}
			return
		case <-deadline:
			t.Fatalf("the writer kept renewing an expired certificate: renew=%d renewExpired=%d", e.count("renew"), e.count("renewExpired"))
		}
	}
}

// Events are best-effort: without a Pod name none is written, and a
// failed write never stops the writer.
func TestWriterEventsAreBestEffort(t *testing.T) {
	e := newExpiredWriter(t)
	e.writer.events = newIdentityEvents(e.kube, "agent", "", time.Now, time.Second, e.writer.logger)
	stop := startWriter(t, e.writer)
	if published := awaitPublish(t, e.writerHarness); string(published.CertificatePEM) != "renewed" {
		t.Fatalf("published with %#v", published)
	}
	stop()
	if list, _ := e.kube.CoreV1().Events("agent").List(context.Background(), metav1.ListOptions{}); len(list.Items) != 0 {
		t.Fatalf("Events without a Pod name: %d", len(list.Items))
	}

	failing := newExpiredWriter(t)
	failing.kube.PrependReactor("create", "events", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
		return true, nil, errors.New("events are forbidden")
	})
	stop = startWriter(t, failing.writer)
	defer stop()
	if published := awaitPublish(t, failing.writerHarness); string(published.CertificatePEM) != "renewed" {
		t.Fatalf("a failed Event write stopped the writer: %#v", published)
	}
}

// A nil reporter (writers built without one) reports nothing and never panics.
func TestIdentityEventsNilIsSilent(t *testing.T) {
	var events *identityEvents
	events.certificateExpired(context.Background(), identity{})
	events.renewedAfterExpiry(context.Background(), identity{})
	events.recoveryRequired(context.Background(), status.Error(codes.FailedPrecondition, "revoked"))
}
