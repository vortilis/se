// metrics_test.go covers the hub's part of the operational metrics and the
// access log: user_hash, the calls left out, the session collector and the
// cluster name map.
package hub

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/licensing"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/observability/ops"
)

func TestUserHasher_StableCaseInsensitiveKeyed(t *testing.T) {
	hash := userHasher([]byte("0123456789abcdef0123"))
	first := hash("Alice@Example.com")
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(first) {
		t.Fatalf("user_hash %q is not 16 hex digits", first)
	}
	if again := hash("alice@example.com"); again != first {
		t.Fatalf("case changed the hash: %q vs %q", again, first)
	}
	if other := hash("bob@example.com"); other == first {
		t.Fatal("two users share a hash")
	}
	if otherKey := userHasher([]byte("another-key-of-16-bytes"))("alice@example.com"); otherKey == first {
		t.Fatal("the key does not change the hash")
	}
}

func TestAccessLogPart_KeyFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, tc := range []struct {
		name     string
		path     string
		wantHash bool
	}{
		{name: "unset", path: ""},
		{name: "missing file", path: filepath.Join(dir, "absent")},
		{name: "short key", path: write("short", "  short-key \n")},
		{name: "usable key", path: write("good", "0123456789abcdef0123456789abcdef\n"), wantHash: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(accessLogKeyFileEnv, tc.path)
			part := accessLogPart(quietLogger(t))
			if (part.Hash != nil) != tc.wantHash {
				t.Fatalf("hash present = %v, want %v", part.Hash != nil, tc.wantHash)
			}
			if part.Skip == nil || !part.Skip(getSessionMethod) {
				t.Fatal("GetSession is not left out")
			}
			if part.Skip("/scout.v1.WatchService/WatchResources") {
				t.Fatal("an ordinary call is left out")
			}
		})
	}
}

func TestAccessLogPart_TrimsKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte("0123456789abcdef0123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(accessLogKeyFileEnv, path)
	part := accessLogPart(quietLogger(t))
	if got, want := part.Hash("alice"), userHasher([]byte("0123456789abcdef0123"))("alice"); got != want {
		t.Fatalf("the trailing newline is part of the key: %q vs %q", got, want)
	}
}

// gatherValues registers c alone and returns each metric's value by name.
func gatherValues(t *testing.T, c prometheus.Collector) map[string]float64 {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	if err := reg.Register(c); err != nil {
		t.Fatal(err)
	}
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]float64{}
	for _, family := range families {
		for _, metric := range family.GetMetric() {
			values[family.GetName()] = metric.GetGauge().GetValue()
		}
	}
	return values
}

func TestHubCollector(t *testing.T) {
	sessions := oidc.NewSessionRegistry(oidcconfig.Default(), nil, nil)
	t.Cleanup(sessions.Stop)
	for _, user := range []string{"alice@example.com", "bob@example.com"} {
		if _, _, err := sessions.TouchOrRegisterWithSeatLimit(user, time.Hour, 0); err != nil {
			t.Fatal(err)
		}
	}

	under := func(mgr *licensing.LicenseManager) map[string]float64 {
		license := &licensingLicense{deps: licensingDeps{manager: mgr, resolver: licensing.NewResolver(mgr, licensing.ModeStandalone, nil)}}
		return gatherValues(t, &hubCollector{sessions: sessions, sessionTTL: time.Hour, license: license})
	}
	for name, tc := range map[string]struct {
		mgr  *licensing.LicenseManager
		want map[string]float64
	}{
		"licensed": {licensing.NewSeatCappedManagerForTest(licensing.PlanServerStd, 5),
			map[string]float64{"scout_sessions_active": 2, "scout_active_users": 2, "scout_license_seats_limit": 5, "scout_license_not_in_force": 0}},
		// With licensing out of the UI only this tells an operator.
		"refused": {licensing.NewInactiveManagerForTest(licensing.PlanServerStd),
			map[string]float64{"scout_license_seats_limit": licensing.FreeSeats, "scout_license_not_in_force": 1}},
	} {
		got := under(tc.mgr)
		for metric, value := range tc.want {
			if got[metric] != value {
				t.Errorf("%s: %s = %v, want %v (all: %v)", name, metric, got[metric], value, got)
			}
		}
	}

	if _, ok := under(licensing.NewSeatCappedManagerForTest(licensing.PlanServerPro, 0))["scout_license_seats_limit"]; ok {
		t.Error("an unlimited license reports a seat limit")
	}
	if none := gatherValues(t, &hubCollector{}); len(none) != 0 {
		t.Errorf("no session registry still reports %v", none)
	}
}

func TestClusterNames(t *testing.T) {
	names := &clusterNames{}
	if names.name("c1") != "" {
		t.Fatal("an empty map names a cluster")
	}
	names.set([]*pbv1.Cluster{{Id: "c1", Name: "prod"}, {Id: "c2", Name: "staging"}})
	if names.name("c1") != "prod" || names.name("c2") != "staging" {
		t.Fatalf("names: %q %q", names.name("c1"), names.name("c2"))
	}
	names.set([]*pbv1.Cluster{{Id: "c2", Name: "stage"}})
	if names.name("c1") != "" || names.name("c2") != "stage" {
		t.Fatal("a refresh does not replace the map")
	}
}

// apiClusterLabels lists the target_cluster values of the Kubernetes API series.
func apiClusterLabels(t *testing.T) map[string]bool {
	t.Helper()
	reg := prometheus.NewRegistry()
	for _, c := range ops.Collectors() {
		if err := reg.Register(c); err != nil {
			t.Fatal(err)
		}
	}
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	labels := map[string]bool{}
	for _, family := range families {
		if family.GetName() != "scout_kube_api_requests_total" {
			continue
		}
		for _, metric := range family.GetMetric() {
			for _, label := range metric.GetLabel() {
				if label.GetName() == ops.TargetClusterLabel {
					labels[label.GetValue()] = true
				}
			}
		}
	}
	return labels
}

func TestClusterNames_ForgetsSeriesNobodyRecords(t *testing.T) {
	names := &clusterNames{}
	ops.SetClusterNamer(names.name)
	t.Cleanup(func() { ops.SetClusterNamer(nil) })
	req := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/api/v1/pods"}}
	observe := func(id string) { ops.ObserveKubeAPI(id, req, &http.Response{StatusCode: 200}, nil, time.Millisecond) }

	observe("rc-names-1") // before the first refresh: counted under the id
	names.set([]*pbv1.Cluster{{Id: "rc-names-1", Name: "names-edge"}, {Id: "names-direct", Name: "names-direct"}})
	observe("rc-names-1")
	observe("names-direct")
	got := apiClusterLabels(t)
	if got["rc-names-1"] || !got["names-edge"] || !got["names-direct"] {
		t.Fatalf("after naming: %v", got)
	}

	names.set([]*pbv1.Cluster{{Id: "rc-names-1", Name: "names-west"}, {Id: "names-direct", Name: "names-direct"}})
	observe("rc-names-1")
	if got = apiClusterLabels(t); got["names-edge"] || !got["names-west"] || !got["names-direct"] {
		t.Fatalf("after a rename: %v", got)
	}

	names.set([]*pbv1.Cluster{{Id: "names-direct", Name: "names-direct"}})
	if got = apiClusterLabels(t); got["names-west"] || !got["names-direct"] {
		t.Fatalf("after the agent left: %v", got)
	}
	names.set(nil)
	if apiClusterLabels(t)["names-direct"] {
		t.Fatal("a direct cluster that left kept its series")
	}
}

func TestMetricsRoleLabel(t *testing.T) {
	if got := (&instance{}).MetricsRoleLabel(); got != "" {
		t.Fatalf("no config: %q", got)
	}
	if got := (&instance{cfg: &config.Config{ProcessRole: pfconfig.Role}}).MetricsRoleLabel(); got != "pf" {
		t.Fatalf("pf role: %q", got)
	}
}

func TestHubMetrics_StopNilSafe(t *testing.T) {
	var none *hubMetrics
	none.Start(t.Context())
	none.Stop()
	idle := &hubMetrics{names: &clusterNames{}}
	idle.Start(t.Context())
	idle.Stop()
	idle.Stop()
}
