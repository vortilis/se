// helm_sources.go wires the hub's own chart sources (helmsources) into the
// main Scout: the Admins area's HubHelmSourcesService (rpc/hub_helm_sources.go)
// and the list itself, which the core's HelmService reads after the chart's
// values (AddHelmSources) — so an admin's change reaches the Helm releases
// pages, and the chart client's allowed hosts, at once on every replica. The
// Admins area's Artifact Hub switch, kept beside the list, reaches the core
// the same way (SetArtifactHub); the chart's values switching it on win.
//
// The service is registered on every main Scout, guard or not (without one it
// answers PermissionDenied, like the rest of the Admins area). The list needs
// the hub's own cluster to keep its Secret in: without in-cluster access (a
// development Scout) there is none, and changes are refused. It reads and
// writes like the cluster visibility policy and takes that policy's retry and
// write budgets (SCOUT_CLUSTER_VISIBILITY_*). Whether its sources may reach
// internal addresses is the hub's values' call (SCOUT_HELM_ADMIN_ALLOW_INTERNAL,
// helmsources.Config, loaded by Prepare). scout-pf serves no chart pages and
// gets nothing.
package hub

import (
	"context"
	"fmt"
	"sync"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/core/helm/sources"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/helmsources"
	"vortilis.com/vorpilot/internal/enterprise/rpc"
	"vortilis.com/vorpilot/internal/service"
)

// wireHelmSources registers the service and hands the list to the core's
// HelmService on the main Scout; the runtime runs the list's read loop (nil
// where there is no list).
func wireHelmSources(w wiring, settings helmsources.Config) (*helmSourcesRuntime, error) {
	if w.Config == nil || !w.Config.IsMainRole() {
		return nil, nil
	}
	var store *helmsources.Store
	if w.InCluster != nil && w.OIDC != nil {
		var err error
		store, err = helmsources.NewStore(w.InCluster, w.PodNamespace, helmsources.Options{
			WatchRetryMin: w.Hub.visibility.WatchRetryMin,
			WatchRetryMax: w.Hub.visibility.WatchRetryMax,
			WriteTimeout:  w.Hub.visibility.WriteTimeout,
			AllowInternal: settings.AllowInternal,
			Logger:        w.Log,
		})
		if err != nil {
			return nil, fmt.Errorf("initialize chart sources store: %w", err)
		}
	}
	// The core logs a values list that does not parse and reads none of it.
	configured, _ := sources.ParseServerSources(w.Config.Lifecycle.Helm.Sources)
	var list rpc.HubHelmSources
	if store != nil { // never a typed nil in the interface
		list = store
	}
	svc := rpc.NewHubHelmSourcesService(w.OIDC, list, configured, sourceChecker(w.Config.Lifecycle.Helm, settings), w.Log).
		WithArtifactHubByValues(w.Config.Lifecycle.Helm.ArtifactHub)
	if err := w.Registrar.RegisterService(&sescoutv1.HubHelmSourcesService_ServiceDesc, svc); err != nil {
		return nil, fmt.Errorf("register chart sources service: %w", err)
	}
	if store == nil {
		return nil, nil
	}
	if w.HelmService != nil {
		w.HelmService.AddHelmSources(store.Sources)
		w.HelmService.SetArtifactHub(store.ArtifactHub)
	}
	return &helmSourcesRuntime{store: store}, nil
}

// sourceChecker tries a source before it is saved with the chart client's
// limits, through a guard allowing that source alone — its internal
// permission only where the hub's values allow it, metadata addresses never.
func sourceChecker(cfg config.HelmConfig, settings helmsources.Config) rpc.SourceChecker {
	limits := service.HelmSourceLimits(cfg)
	return func(ctx context.Context, source sources.Source) (sources.CheckResult, error) {
		// One source timeout for the whole check (a registry's ping and token
		// request included): the form waits on it.
		ctx, cancel := context.WithTimeout(ctx, cfg.SourceTimeout)
		defer cancel()
		source.AllowInternal = source.AllowInternal && settings.AllowInternal
		return sources.Check(ctx, source, sources.SourcesGuard([]sources.Source{source}), limits)
	}
}

// helmSourcesRuntime runs the list's read loop from Start to Stop. Nil-safe.
type helmSourcesRuntime struct {
	store *helmsources.Store

	mu     sync.Mutex
	cancel context.CancelFunc // guarded by mu; set while running
	done   chan struct{}      // guarded by mu
	ended  bool               // guarded by mu; no Start after Stop
}

// Start runs the read loop until parent ends or Stop. Idempotent.
func (r *helmSourcesRuntime) Start(parent context.Context) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cancel != nil || r.ended {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	r.cancel, r.done = cancel, make(chan struct{})
	go func(done chan struct{}) {
		defer close(done)
		r.store.Run(ctx)
	}(r.done)
}

// Stop ends the read loop and waits for it (its API calls and sleeps are
// bound to its context). Idempotent.
func (r *helmSourcesRuntime) Stop() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.ended = true
	cancel, done := r.cancel, r.done
	r.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	<-done
}
