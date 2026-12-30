// update_check.go wires the daily update check (updatecheck) into the main
// Scout: the leader asks, and HubSessionService hands what it learned to
// administrators. Nothing is wired where the check is off, or without what it
// needs: the hub's own cluster to keep the answer in, leader election, the
// sign-in guard (without it nobody is an administrator) and a license manager.
package hub

import (
	"vortilis.com/vorpilot/internal/enterprise/licensing"
	"vortilis.com/vorpilot/internal/enterprise/updatecheck"
	"vortilis.com/vorpilot/internal/version"
)

func wireUpdateCheck(w wiring, settings updatecheck.Config) {
	checker := newUpdateChecker(w, settings, licensing.PlatformURL)
	if checker == nil {
		return
	}
	w.HubSession.SetAnnouncements(checker.Lines)
	w.LeaseManager.RunWhenLeader("update-check", checker.Run)
}

// newUpdateChecker is the check of w's Scout against platformURL; nil where
// there is none.
func newUpdateChecker(w wiring, settings updatecheck.Config, platformURL string) *updatecheck.Checker {
	if !settings.Enabled || w.Config == nil || !w.Config.IsMainRole() || w.InCluster == nil || w.LeaseManager == nil ||
		w.HubSession == nil || w.License == nil || w.License.deps.manager == nil {
		return nil
	}
	return updatecheck.New(w.InCluster, w.PodNamespace, version.Version,
		updatecheck.NewClient(platformURL), w.License.updateCheck, w.Log)
}

// updateCheck is what the update check asks about the license. Requires a
// manager.
func (l *licensingLicense) updateCheck() updatecheck.License {
	held, data := l.deps.manager.State() != licensing.StateNoLicense, l.deps.manager.Data()
	return updatecheck.License{
		InForce: l.deps.resolver.Licensed() != nil,
		// TTL 0 is an air-gapped license, in force or not. One that is there and
		// was not read may be one.
		NoRequests: held && (data == nil || data.TTL == 0),
	}
}
