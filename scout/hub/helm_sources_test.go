// helm_sources_test.go covers the check the hub gives the Admins area's chart
// sources: a source marked allowInternal reaches an in-cluster repository
// only where the hub's values allow it, and the guard holds that source alone.
package hub

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/core/helm/sources"
	"vortilis.com/vorpilot/internal/enterprise/helmsources"
)

func TestSourceCheckerHonorsTheValues(t *testing.T) {
	repo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("apiVersion: v1\nentries:\n  web: []\n"))
	}))
	defer repo.Close()
	cfg := config.HelmConfig{SourceTimeout: 2 * time.Second, MaxIndexMiB: 1, MaxChartMiB: 1, MaxRedirects: 5}
	internal := sources.Source{Name: "lan", Kind: sources.KindHTTP, URL: repo.URL, AllowInternal: true}

	if _, err := sourceChecker(cfg, helmsources.Config{AllowInternal: false})(t.Context(), internal); !errors.Is(err, sources.ErrNotAllowed) {
		t.Fatalf("allowInternal without the values' permission reached the cluster: %v", err)
	}
	result, err := sourceChecker(cfg, helmsources.Config{AllowInternal: true})(t.Context(), internal)
	if err != nil || result.Charts != 1 {
		t.Fatalf("with the permission: %+v %v", result, err)
	}
	// Without its own mark a source stays out of internal addresses either way.
	public := internal
	public.AllowInternal = false
	if _, err := sourceChecker(cfg, helmsources.Config{AllowInternal: true})(t.Context(), public); !errors.Is(err, sources.ErrNotAllowed) {
		t.Fatalf("a source without the mark: %v", err)
	}
}
