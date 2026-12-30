// refusals_test.go covers the refusal diagnostics: the throttle (one line per
// key and interval, the held-back count, bounded keys), the reason, user and
// lease end in the log of a recognized token, the client key of an unknown
// one, and the texts of the idle and expired answers.
package kubeaccess

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/visibility"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

func TestLogThrottle_OneLinePerIntervalAndTheHeldBackCount(t *testing.T) {
	throttle := NewLogThrottle(10 * time.Minute)
	t0 := time.Date(2026, 11, 27, 8, 0, 0, 0, time.UTC)
	if ok, held := throttle.Allow("a", t0); !ok || held != 0 {
		t.Fatalf("first line: %v %d", ok, held)
	}
	for i := 1; i <= 3; i++ {
		if ok, _ := throttle.Allow("a", t0.Add(time.Duration(i)*time.Minute)); ok {
			t.Fatalf("line %d inside the interval went through", i)
		}
	}
	if ok, _ := throttle.Allow("b", t0.Add(time.Minute)); !ok {
		t.Fatal("another key was held back")
	}
	ok, held := throttle.Allow("a", t0.Add(10*time.Minute))
	if !ok || held != 3 {
		t.Fatalf("after the interval: %v, held %d, want 3", ok, held)
	}
	if ok, held := throttle.Allow("a", t0.Add(25*time.Minute)); !ok || held != 0 {
		t.Fatalf("the count was not reset: %v %d", ok, held)
	}
}

func TestLogThrottle_KeepsBoundedKeys(t *testing.T) {
	throttle := NewLogThrottle(time.Hour)
	now := time.Date(2026, 11, 27, 8, 0, 0, 0, time.UTC)
	for i := 0; i < 3*throttleMaxKeys; i++ {
		throttle.Allow(fmt.Sprintf("k%d", i), now)
	}
	if got := len(throttle.entries); got > throttleMaxKeys {
		t.Fatalf("%d keys kept, at most %d", got, throttleMaxKeys)
	}
	var nilThrottle *LogThrottle
	if ok, _ := nilThrottle.Allow("x", now); !ok {
		t.Fatal("a nil throttle held a line back")
	}
}

func TestIdleMessage_NamesThePeriod(t *testing.T) {
	for idle, want := range map[time.Duration]string{
		30 * 24 * time.Hour: "after 30 days without use",
		24 * time.Hour:      "after 1 day without use",
		36 * time.Hour:      "after 36h0m0s without use",
	} {
		if got := idleMessage(idle); !strings.Contains(got, want) {
			t.Errorf("idleMessage(%s) = %q, want %q in it", idle, got, want)
		}
	}
}

// heldFor is how many lines key has held back now.
func (t *LogThrottle) heldFor(key string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	if entry, ok := t.entries[key]; ok {
		return entry.held
	}
	return -1
}

// logLines reads the JSON lines a file logger wrote.
func logLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var lines []map[string]any
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var line map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &line); err != nil {
			t.Fatalf("log line %q: %v", scanner.Text(), err)
		}
		lines = append(lines, line)
	}
	return lines
}

func refusalLines(lines []map[string]any) []map[string]any {
	var refused []map[string]any
	for _, line := range lines {
		if line["message"] == "kubectl refused" {
			refused = append(refused, line)
		}
	}
	return refused
}

// withFileLogger gives the harness's proxy a JSON logger writing to a file.
func withFileLogger(t *testing.T, h *harness) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "proxy.log")
	logger, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelInfo, Format: "json", Output: path, Component: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	h.proxy.opts.Logger = logger
	h.proxy.refusalLog = NewLogThrottle(10 * time.Minute)
	return path
}

func TestProxy_LeaseRefusalIsLoggedWithTheUserOncePerInterval(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	path := withFileLogger(t, h)
	// The refusal is logged after the answer is written: the clock is atomic
	// and the test waits for the line.
	var clock atomic.Int64
	clock.Store(time.Now().Add(25 * time.Hour).UnixNano())
	h.proxy.now = func() time.Time { return time.Unix(0, clock.Load()) }

	for i := 0; i < 3; i++ {
		resp := h.request(t, http.MethodGet, "prod", "/version", nil)
		if code, message := statusOf(t, resp); code != http.StatusUnauthorized || !strings.Contains(message, "needs renewal") {
			t.Fatalf("status %d %q, want 401 asking for renewal", code, message)
		}
		if !strings.Contains(resp.Header.Get("Warning"), RenewPath) {
			t.Fatalf("warning %q names no renewal page", resp.Header.Get("Warning"))
		}
	}
	waitUntil(t, "three refusals counted", func() bool {
		return h.proxy.refusalLog.heldFor("token "+h.tokenID+" "+RefusedLeaseExpired) == 2
	})
	refused := refusalLines(logLines(t, path))
	if len(refused) != 1 {
		t.Fatalf("%d refusal lines for three refusals in one interval, want 1: %v", len(refused), refused)
	}
	line := refused[0]
	if line["reason"] != RefusedLeaseExpired || line["user"] != "alice@example.com" || line["token"] != h.tokenID || line["cluster"] != "prod" {
		t.Fatalf("refusal line = %v", line)
	}
	if end, _ := line["lease_end"].(string); end == "" {
		t.Fatalf("no lease end in %v", line)
	}
	if line["level"] != "warning" {
		t.Fatalf("level = %v", line["level"])
	}

	// After the interval the next refusal is written with the two held back.
	clock.Add(int64(11 * time.Minute))
	h.request(t, http.MethodGet, "prod", "/version", nil)
	waitUntil(t, "the line after the interval", func() bool { return len(refusalLines(logLines(t, path))) == 2 })
	if refused = refusalLines(logLines(t, path)); refused[1]["held_back"] != float64(2) {
		t.Fatalf("after the interval: %v", refused)
	}
}

func TestProxy_UnknownTokenIsLoggedWithoutAUser(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	path := withFileLogger(t, h)
	id, _, _ := ParseToken(h.token)
	wrongSecret := TokenPrefix + id + "_" + strings.Repeat("A", 43)
	resp := h.request(t, http.MethodGet, "prod", "/api", http.Header{"Authorization": {"Bearer " + wrongSecret}})
	if code, message := statusOf(t, resp); code != http.StatusUnauthorized || message != msgUnauthorized {
		t.Fatalf("status %d %q", code, message)
	}
	waitUntil(t, "the refusal line", func() bool { return len(refusalLines(logLines(t, path))) == 1 })
	refused := refusalLines(logLines(t, path))
	// A wrong secret must not confirm the id it names.
	if refused[0]["user"] != "" || refused[0]["token"] != "" || refused[0]["reason"] != RefusedUnknownToken {
		t.Fatalf("refusal line = %v", refused[0])
	}
}

func TestProxy_IdleAndExpiredHaveTheirOwnAnswers(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	var clock atomic.Int64
	h.proxy.now = func() time.Time { return time.Unix(0, clock.Load()) }
	issued := time.Now()

	// Idle: past 30 days without use (the harness's policy), the lease long gone.
	clock.Store(issued.Add(31 * 24 * time.Hour).UnixNano())
	resp := h.request(t, http.MethodGet, "prod", "/version", nil)
	if code, message := statusOf(t, resp); code != http.StatusUnauthorized || !strings.Contains(message, "after 30 days without use") {
		t.Fatalf("idle: status %d %q", code, message)
	}
	if resp.Header.Get("Warning") == "" {
		t.Fatal("idle: no warning")
	}

	// Expired: a token issued with a maximum lifetime of 3 days (stamped at
	// issue), checked before idle and the lease.
	settings := visibility.DefaultKubectlSettings()
	settings.MaxLifetimeDays = 3
	raw, _, err := h.writer.Issue(context.Background(), Identity{User: "bob@example.com", Groups: []string{"dev"}, GroupsHash: "h1"}, "", settings)
	if err != nil {
		t.Fatal(err)
	}
	clock.Store(issued.Add(4 * 24 * time.Hour).UnixNano())
	resp = h.request(t, http.MethodGet, "prod", "/version", http.Header{"Authorization": {"Bearer " + raw}})
	if code, message := statusOf(t, resp); code != http.StatusUnauthorized || message != msgExpired {
		t.Fatalf("expired: status %d %q", code, message)
	}
}
