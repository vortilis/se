// checker_test.go covers when the hub asks — once a day, an hour after a
// failure, not again after a restart or a change of leader, never with an
// air-gapped license or without a place to note the time — what goes out with
// a request, and that a broken answer changes nothing.
package updatecheck

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
	"vortilis.com/vorpilot/internal/version"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

const testNamespace = "hub"

// hub is one hub: its Secret survives the checkers (replicas, restarts) made
// over it.
type hub struct {
	t       *testing.T
	client  *fake.Clientset
	license License
	asked   int
	err     error
	answer  Answer
}

func newHub(t *testing.T) *hub {
	return &hub{t: t, client: fake.NewClientset(), answer: Answer{Latest: "0.22.0"}}
}

func (h *hub) checker() *Checker {
	h.t.Helper()
	log, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelError, Format: "text", Output: "stdout"})
	if err != nil {
		h.t.Fatal(err)
	}
	c := New(h.client, testNamespace, "0.21.0", NewClient("http://unused"), func() License { return h.license }, log)
	c.ask = func(_ context.Context, hasKey bool) (Answer, error) {
		h.asked++
		if hasKey != h.license.InForce {
			h.t.Errorf("hasKey = %v, want %v", hasKey, h.license.InForce)
		}
		return h.answer, h.err
	}
	return c
}

// lead runs a new leader for d.
func (h *hub) lead(d time.Duration) *Checker {
	c := h.checker()
	ctx, cancel := context.WithCancel(h.t.Context())
	go c.Run(ctx)
	time.Sleep(d)
	cancel()
	synctest.Wait()
	return c
}

func (h *hub) wantAsked(want int, when string) {
	h.t.Helper()
	if h.asked != want {
		h.t.Fatalf("%s: asked %d time(s), want %d", when, h.asked, want)
	}
}

func TestAsksOnceADayAcrossRestarts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHub(t)
		h.lead(startDelay - time.Second)
		h.wantAsked(0, "a leader that has just started")
		c := h.lead(startDelay + time.Second)
		h.wantAsked(1, "the first check")
		if lines := c.Lines(); len(lines) != 1 || lines[0].ID != "version-0.22.0" {
			t.Fatalf("lines = %+v", lines)
		}
		for range 5 {
			// A new leader shows what the last one learned, before asking.
			if lines := h.lead(time.Hour).Lines(); len(lines) != 1 {
				t.Fatalf("lines after a restart = %+v", lines)
			}
		}
		h.wantAsked(1, "five restarts in the same day")
		h.lead(3 * 24 * time.Hour)
		h.wantAsked(4, "three more days")
	})
}

func TestRetriesInAnHourAndKeepsTheLastAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHub(t)
		h.lead(startDelay + time.Second)
		h.err = context.DeadlineExceeded
		c := h.lead(24*time.Hour + 3*time.Hour)
		h.wantAsked(5, "a day and three hours, the last three without an answer") // at 24h, 25h, 26h, 27h
		if len(c.Lines()) != 1 {
			t.Fatal("the last answer went away with a failed request")
		}
		for range 5 {
			h.lead(startDelay + time.Second)
		}
		h.wantAsked(5, "restarts within the hour of a failed request")
	})
}

func TestNeverAsksWithAnAirGappedLicense(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHub(t)
		h.lead(startDelay + time.Second)
		h.license.NoRequests = true
		if lines := h.lead(3 * 24 * time.Hour).Lines(); lines != nil {
			t.Fatalf("lines = %+v, want none", lines)
		}
		h.wantAsked(1, "three days with an air-gapped license")
		h.license = License{InForce: true}
		h.lead(startDelay + time.Second)
		h.wantAsked(2, "an online key instead of it")
	})
}

func TestDoesNotAskWithoutNotingTheTime(t *testing.T) {
	forbidden := apierrors.NewForbidden(corev1.Resource("secrets"), SecretName, nil)
	for _, verb := range []string{"get", "create"} {
		synctest.Test(t, func(t *testing.T) {
			h := newHub(t)
			h.client.PrependReactor(verb, "secrets", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, forbidden })
			h.lead(2 * 24 * time.Hour)
			h.wantAsked(0, "a Secret that cannot be used ("+verb+")")
		})
	}
	synctest.Test(t, func(t *testing.T) {
		// Another replica, which still thought it led, wrote in between.
		h := newHub(t)
		conflict := apierrors.NewConflict(corev1.Resource("secrets"), SecretName, nil)
		h.lead(startDelay + time.Second)
		h.client.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, conflict })
		h.lead(2 * 24 * time.Hour)
		h.wantAsked(1, "a write that lost")
	})
}

func TestStrangeContentOfTheSecret(t *testing.T) {
	for name, tc := range map[string]struct {
		state string
		asked int // within an hour and the start delay
	}{
		"not JSON":               {"{", 1},
		"empty":                  {"", 1},
		"a time in the future":   {`{"askedAt":"2100-01-01T00:00:00Z","answered":true}`, 1},
		"a clock a little ahead": {`{"askedAt":"2000-01-01T00:01:00Z","answered":true}`, 0},
		"an answer by other rules": {`{"askedAt":"1999-12-31T23:59:00Z","answered":true,` +
			`"answer":{"latest":"0.21.0","announcements":[{"id":"x","text":"t","until":"2100-01-01","link":{"text":"l","url":"https://example.com/"}}]}}`, 0},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { // starts at 2000-01-01
				h := newHub(t)
				h.client = fake.NewClientset(&corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Name: SecretName, Namespace: testNamespace},
					Data:       map[string][]byte{dataKey: []byte(tc.state)},
				})
				c := h.lead(time.Hour)
				h.wantAsked(tc.asked, name)
				if tc.asked == 0 && len(c.Lines()) != 0 {
					t.Fatalf("lines = %+v, want none", c.Lines())
				}
				if tc.asked == 0 {
					h.lead(25 * time.Hour)
					h.wantAsked(1, "a day later")
				}
			})
		})
	}
}

func TestNoLinesBeforeAnythingWasLearned(t *testing.T) {
	if lines := newHub(t).checker().Lines(); lines != nil {
		t.Fatalf("lines = %+v", lines)
	}
}

// What failed logs once is told by the cause: the text around it names a new
// port with every connection.
func TestAFailureIsKnownByItsCause(t *testing.T) {
	c := newHub(t).checker()
	reset := func(port int) error {
		return fmt.Errorf("ask: %w", &net.OpError{Op: "read", Net: "tcp", Source: &net.TCPAddr{Port: port}, Err: syscall.ECONNRESET})
	}
	lookup := func(port int) error {
		return fmt.Errorf("ask: %w", &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{
			Name: "api.vortilis.com", Err: fmt.Sprintf("read udp 10.0.0.1:%d: i/o timeout", port), IsTimeout: true,
		}})
	}
	var first string
	for _, failure := range []func(port int) error{reset, lookup} {
		c.failed(t.Context(), "request", failure(50001))
		if c.failure == first {
			t.Fatalf("another cause was not noticed: %q", c.failure)
		}
		first = c.failure
		c.failed(t.Context(), "request", failure(50002))
		if c.failure != first {
			t.Fatalf("the same failure twice: %q, then %q", first, c.failure)
		}
	}
	// The API server and the platform may refuse in the same words.
	c.failed(t.Context(), "Secret", lookup(50003))
	if c.failure == first {
		t.Fatalf("a failure of something else was not noticed: %q", c.failure)
	}
	first = c.failure
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	c.failed(ended, "request", context.Canceled)
	if c.failure != first {
		t.Fatalf("losing leadership counted as a failure: %q", c.failure)
	}
}

func TestRequestCarriesTheVersionAndTheKeyFlagOnly(t *testing.T) {
	var seen atomic.Pointer[http.Request]
	var body atomic.Value
	status, reply := http.StatusOK, `{"latest":"0.22.0","announcements":[]}`
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		seen.Store(r)
		body.Store(string(data))
		w.WriteHeader(status)
		_, _ = io.WriteString(w, reply)
	}))
	defer platform.Close()
	client := NewClient(platform.URL + "/license")

	answer, err := client.Ask(t.Context(), true)
	if err != nil || answer.Latest != "0.22.0" {
		t.Fatalf("Ask = %+v, %v", answer, err)
	}
	r := seen.Load()
	if r.Method != http.MethodPost || r.URL.String() != "/license/update-check" || body.Load() != `{"hasKey":true}` || r.Header.Get("X-Vtl-Version") != version.Version {
		t.Fatalf("request = %s %s, body %s, headers %v", r.Method, r.URL, body.Load(), r.Header)
	}
	for name := range r.Header {
		switch name {
		case "Content-Type", "Content-Length", "X-Vtl-Version", "Accept-Encoding", "User-Agent": // the last two are Go's own
		default:
			t.Errorf("the request carries %s: %v", name, r.Header[name])
		}
	}

	// A platform that does not know the call yet, and somebody else's page.
	for _, tc := range []struct {
		status int
		reply  string
	}{{http.StatusNotImplemented, `{"error":"not_implemented"}`}, {http.StatusOK, "<html>Sign in</html>"}} {
		status, reply = tc.status, tc.reply
		if _, err := client.Ask(t.Context(), false); err == nil {
			t.Errorf("%d %s was taken for an answer", tc.status, tc.reply)
		}
	}
}

func TestConfig(t *testing.T) {
	env := func(value string, set bool) config.EnvSource {
		return func(key string) (string, bool) { return value, set && key == EnvEnabled }
	}
	for _, tc := range []struct {
		value string
		set   bool
		want  bool
	}{{"", false, true}, {"true", true, true}, {"false", true, false}} {
		cfg, err := LoadConfig(env(tc.value, tc.set))
		if err != nil || cfg.Enabled != tc.want {
			t.Errorf("%q: %+v, %v; want %v", tc.value, cfg, err, tc.want)
		}
	}
	if _, err := LoadConfig(env("flase", true)); err == nil {
		t.Error("a misspelled value was accepted")
	}
	rows := Config{}.AdminVariables(env("false", true))
	if err := adminvars.Check(rows); err != nil || rows[0].Value != "false" || rows[0].DefaultValue != "true" || !rows[0].InEnvironment || rows[0].Adjusted {
		t.Errorf("row = %+v, %v", rows[0], err)
	}
}
