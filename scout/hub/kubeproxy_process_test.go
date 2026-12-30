// kubeproxy_process_test.go covers the kube-proxy process around its kubectl
// half: it refuses
// another role, Server CE, embedded Scout, kubectl access off and malformed
// settings (its own, the agents' and the hub's) before it builds anything; it
// answers the probes itself from the
// half's readiness, hands every other path to the half untouched, and starts
// and stops its license.
package hub

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccessconfig"
)

func TestLoadKubeProxySettings_RefusesBeforeAnythingIsBuilt(t *testing.T) {
	env := func(values map[string]string) config.EnvSource {
		return func(key string) (string, bool) { v, ok := values[key]; return v, ok }
	}
	on := env(map[string]string{"SCOUT_KUBE_ACCESS_ENABLED": "true"})
	licensed := func() *config.Config {
		return &config.Config{ProcessRole: kubeaccessconfig.Role, LicensingRequired: true}
	}
	if settings, err := loadKubeProxySettings(licensed(), on); err != nil || !settings.kubeAccess.Enabled || settings.enrollment.Enabled {
		t.Fatalf("a licensed hub = %+v, %v", settings, err)
	}
	// The agents' settings come along, validated for the role.
	withAgents := env(map[string]string{
		"SCOUT_KUBE_ACCESS_ENABLED": "true", "SCOUT_AGENT_ENROLLMENT_ENABLED": "true",
		"SCOUT_AGENT_REGISTRY_ADDRESS": "registry:50053", "SCOUT_AGENT_REGISTRY_SERVER_NAME": "registry.test",
	})
	if settings, err := loadKubeProxySettings(licensed(), withAgents); err != nil || !settings.enrollment.Enabled ||
		settings.enrollment.RegistryAddress != "registry:50053" {
		t.Fatalf("a licensed hub with agents = %+v, %v", settings, err)
	}
	if _, err := loadKubeProxySettings(licensed(), env(map[string]string{
		"SCOUT_KUBE_ACCESS_ENABLED": "true", "SCOUT_AGENT_ENROLLMENT_ENABLED": "true",
	})); err == nil || !strings.Contains(err.Error(), "agent registry address") {
		t.Fatalf("agents without a registry: err = %v", err)
	}
	// The hub's settings and the agent discovery timing come along too:
	// an out-of-range catalog value stops the process.
	if settings, err := loadKubeProxySettings(licensed(), env(map[string]string{
		"SCOUT_KUBE_ACCESS_ENABLED": "true", "SCOUT_AGENT_DISCOVERY_MAX_AGE": "3m", "SCOUT_CLUSTER_VISIBILITY_WRITE_TIMEOUT": "4s",
	})); err != nil || settings.discovery.MaxAge != 3*time.Minute || settings.hub == nil || settings.hub.visibility.WriteTimeout != 4*time.Second {
		t.Fatalf("hub settings and discovery = %+v, %v", settings, err)
	}
	if _, err := loadKubeProxySettings(licensed(), env(map[string]string{
		"SCOUT_KUBE_ACCESS_ENABLED": "true", "SCOUT_CATALOG_READY_TIMEOUT": "10s",
	})); err == nil || !strings.Contains(err.Error(), "invalid catalog config") {
		t.Fatalf("an out-of-range catalog value: err = %v", err)
	}
	for name, tc := range map[string]struct {
		cfg     *config.Config
		env     config.EnvSource
		wantErr string
	}{
		"another role":   {&config.Config{ProcessRole: config.ProcessRoleDefault}, on, "SCOUT_PROCESS_ROLE"},
		"Server CE":      {&config.Config{ProcessRole: kubeaccessconfig.Role}, on, "Server CE"},
		"feature off":    {licensed(), env(nil), "SCOUT_KUBE_ACCESS_ENABLED"},
		"malformed":      {licensed(), env(map[string]string{"SCOUT_KUBE_ACCESS_ENABLED": "true", "SCOUT_KUBE_ACCESS_TRUSTED_HOPS": "x"}), "SCOUT_KUBE_ACCESS_TRUSTED_HOPS"},
		"out of bounds":  {licensed(), env(map[string]string{"SCOUT_KUBE_ACCESS_ENABLED": "true", "SCOUT_KUBE_ACCESS_TRUSTED_HOPS": "9"}), "SCOUT_KUBE_ACCESS_TRUSTED_HOPS"},
		"embedded Scout": {func() *config.Config { c := licensed(); c.Embedded = true; return c }(), on, "embedded"},
	} {
		if _, err := loadKubeProxySettings(tc.cfg, tc.env); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: err = %v, want one naming %q", name, err, tc.wantErr)
		}
	}
}

// fakeKubeProxyHalf records what the handler routes to it and its Close calls.
type fakeKubeProxyHalf struct {
	ready  bool
	paths  []string
	closed int
}

func (f *fakeKubeProxyHalf) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		f.paths = append(f.paths, req.URL.RawPath+"|"+req.URL.Path)
		w.WriteHeader(http.StatusTeapot)
	})
}
func (f *fakeKubeProxyHalf) Ready() bool         { return f.ready }
func (f *fakeKubeProxyHalf) Run(context.Context) {}
func (f *fakeKubeProxyHalf) PolicyChanged()      {}
func (f *fakeKubeProxyHalf) Close()              { f.closed++ }

// countingLicense counts Start and Stop.
type countingLicense struct {
	otherLicense
	mu               sync.Mutex
	started, stopped int
}

func (l *countingLicense) Start(context.Context) { l.mu.Lock(); l.started++; l.mu.Unlock() }
func (l *countingLicense) Stop()                 { l.mu.Lock(); l.stopped++; l.mu.Unlock() }
func (l *countingLicense) counts() (int, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.started, l.stopped
}

// run starts the license (its watchers, observer and expiry tick
// keep the half's policy current) and close stops it, also on a partial
// build; close also closes the kubectl half (the agent deps live
// there).
func TestKubeProxyRuntime_StartsAndStopsTheLicense(t *testing.T) {
	license := &countingLicense{}
	half := &fakeKubeProxyHalf{}
	r := &kubeProxyRuntime{
		cfg: &config.Config{}, log: quietLogger(t), license: license, role: half,
		server: &http.Server{Addr: "127.0.0.1:0", ReadHeaderTimeout: time.Second},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.run(ctx) }()
	waitUntil(t, "the license started", func() bool { started, _ := license.counts(); return started > 0 })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	r.close()
	if started, stopped := license.counts(); started != 1 || stopped != 1 {
		t.Fatalf("license Start/Stop = %d/%d, want 1/1", started, stopped)
	}
	if half.closed != 1 {
		t.Fatalf("half Close = %d, want 1", half.closed)
	}

	partialLicense := &countingLicense{}
	(&kubeProxyRuntime{license: partialLicense}).close()
	if _, stopped := partialLicense.counts(); stopped != 1 {
		t.Fatal("close on a partial build did not stop the license")
	}
}

func TestKubeProxyHandler_ProbesAndPassThrough(t *testing.T) {
	half := &fakeKubeProxyHalf{}
	handler := kubeProxyHandler(half, nil)
	get := func(path string) int {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		return recorder.Code
	}
	if code := get("/healthz"); code != http.StatusOK {
		t.Fatalf("/healthz = %d", code)
	}
	if code := get("/readyz"); code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz before ready = %d", code)
	}
	half.ready = true
	if code := get("/readyz"); code != http.StatusOK {
		t.Fatalf("/readyz when ready = %d", code)
	}
	// CRDs older than this version hold readiness until they fit, then the
	// gate latches.
	gate := &crdGate{}
	gated := kubeProxyHandler(half, gate)
	probeGated := func() int {
		recorder := httptest.NewRecorder()
		gated.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		return recorder.Code
	}
	if code := probeGated(); code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz before the CRDs fit = %d", code)
	}
	gate.passed.Store(true)
	if code := probeGated(); code != http.StatusOK {
		t.Fatalf("/readyz once the CRDs fit = %d", code)
	}
	// The kubectl half gets the raw path: no cleaning, no redirect.
	if code := get("/kube/prod/api/v1/namespaces/a%2Fb/pods"); code != http.StatusTeapot {
		t.Fatalf("/kube/ path = %d", code)
	}
	if len(half.paths) != 1 || !strings.Contains(half.paths[0], "a%2Fb") {
		t.Fatalf("paths handed over = %v", half.paths)
	}
}
