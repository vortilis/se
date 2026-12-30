// lease_test.go verifies the expiry rules computed at check time: the lease
// (reset, lengthening never revives, shortening cuts at once), idleness counted
// from UI and kubectl activity, the absolute lifetime under the current policy,
// the stream deadline, and the GetSession hook's renewal and activity triggers.
package kubeaccess

import (
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/visibility"
)

var now = time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)

func settingsWith(mutate func(*visibility.KubectlSettings)) visibility.KubectlSettings {
	settings := visibility.DefaultKubectlSettings()
	if mutate != nil {
		mutate(&settings)
	}
	return settings
}

func renewedGrant(renewedAt time.Time, lease time.Duration) *Grant {
	return &Grant{User: "alice", RenewedAt: renewedAt, LeaseExpiresAt: renewedAt.Add(lease), LastActivityAt: renewedAt, GroupsHash: "h"}
}

func freshToken() Token {
	return Token{ID: "0123456789abcdef0123", User: "alice", CreatedAt: now.Add(-time.Hour)}
}

func TestEvaluate_LiveLeaseAndDeadline(t *testing.T) {
	grant := renewedGrant(now.Add(-time.Hour), 24*time.Hour)
	verdict := Evaluate(freshToken(), grant, time.Time{}, settingsWith(nil), now)
	if !verdict.Allowed() || !verdict.Deadline.Equal(now.Add(23*time.Hour)) {
		t.Fatalf("verdict = %+v", verdict)
	}
}

func TestEvaluate_LeaseRules(t *testing.T) {
	cases := map[string]struct {
		grant    *Grant
		settings visibility.KubectlSettings
		want     Reason
	}{
		"no grant":      {nil, settingsWith(nil), ReasonLeaseExpired},
		"never renewed": {&Grant{User: "alice"}, settingsWith(nil), ReasonLeaseExpired},
		"lease over":    {renewedGrant(now.Add(-25*time.Hour), 24*time.Hour), settingsWith(nil), ReasonLeaseExpired},
		"reset after renewal": {renewedGrant(now.Add(-time.Hour), 24*time.Hour), settingsWith(func(s *visibility.KubectlSettings) {
			s.LeaseResetBefore = now.Add(-time.Minute)
		}), ReasonLeaseExpired},
		"renewed after reset": {renewedGrant(now.Add(-time.Minute), 24*time.Hour), settingsWith(func(s *visibility.KubectlSettings) {
			s.LeaseResetBefore = now.Add(-time.Hour)
		}), ReasonNone},
		// Renewed 20 days ago with a 24 h lease; the admin then sets 30 days.
		// The written lease end still bounds it: lengthening never revives.
		"lengthening does not revive": {renewedGrant(now.Add(-20*24*time.Hour), 24*time.Hour), settingsWith(func(s *visibility.KubectlSettings) {
			s.LeaseHours = 30 * 24
			s.IdleDays = 0
		}), ReasonLeaseExpired},
		// Renewed 3 h ago with 24 h; the admin shortens to 2 h: cut at once.
		"shortening cuts at once": {renewedGrant(now.Add(-3*time.Hour), 24*time.Hour), settingsWith(func(s *visibility.KubectlSettings) {
			s.LeaseHours = 2
		}), ReasonLeaseExpired},
	}
	for name, tc := range cases {
		if got := Evaluate(freshToken(), tc.grant, time.Time{}, tc.settings, now).Reason; got != tc.want {
			t.Errorf("%s: reason %v, want %v", name, got, tc.want)
		}
	}
}

func TestEvaluate_IdleCountsUIAndKubectlActivity(t *testing.T) {
	settings := settingsWith(func(s *visibility.KubectlSettings) { s.IdleDays = 7; s.LeaseHours = 30 * 24 })
	token := freshToken()
	token.CreatedAt = now.Add(-20 * 24 * time.Hour)
	stale := renewedGrant(now.Add(-10*24*time.Hour), 30*24*time.Hour)

	if got := Evaluate(token, stale, time.Time{}, settings, now).Reason; got != ReasonIdle {
		t.Fatalf("10 days without activity: %v", got)
	}
	// kubectl-only user: a token of theirs was used yesterday.
	if verdict := Evaluate(token, stale, now.Add(-24*time.Hour), settings, now); !verdict.Allowed() || !verdict.Deadline.Equal(now.Add(6*24*time.Hour)) {
		t.Fatalf("kubectl activity: %+v", verdict)
	}
	// UI-only user: the grant recorded activity yesterday.
	active := *stale
	active.LastActivityAt = now.Add(-24 * time.Hour)
	if got := Evaluate(token, &active, time.Time{}, settings, now).Reason; got != ReasonNone {
		t.Fatalf("UI activity: %v", got)
	}
	off := settingsWith(func(s *visibility.KubectlSettings) { s.IdleDays = 0; s.LeaseHours = 30 * 24 })
	if got := Evaluate(token, stale, time.Time{}, off, now).Reason; got != ReasonNone {
		t.Fatalf("idle expiry off: %v", got)
	}
}

func TestEvaluate_AbsoluteLifetimeUnderCurrentPolicy(t *testing.T) {
	grant := renewedGrant(now.Add(-time.Hour), 24*time.Hour)
	old := freshToken()
	old.CreatedAt = now.Add(-100 * 24 * time.Hour)
	old.LastUsedAt = now
	settings := settingsWith(func(s *visibility.KubectlSettings) { s.IdleDays = 0 })

	if got := Evaluate(old, grant, now, settings, now).Reason; got != ReasonNone {
		t.Fatalf("no lifetime: %v", got)
	}
	// Enabling the maximum applies to tokens issued before it existed.
	settings.MaxLifetimeDays = 90
	if got := Evaluate(old, grant, now, settings, now).Reason; got != ReasonExpired {
		t.Fatalf("enabled lifetime: %v", got)
	}
	stamped := freshToken()
	stamped.ExpiresAt = now.Add(-time.Second)
	if got := Evaluate(stamped, grant, now, settingsWith(nil), now).Reason; got != ReasonExpired {
		t.Fatalf("stamped expiry: %v", got)
	}
	soon := freshToken()
	soon.ExpiresAt = now.Add(10 * time.Minute)
	if verdict := Evaluate(soon, grant, now, settingsWith(nil), now); !verdict.Deadline.Equal(soon.ExpiresAt) {
		t.Fatalf("deadline = %v, want the stamped expiry", verdict.Deadline)
	}
}

func TestRenewalAndActivityTriggers(t *testing.T) {
	settings := settingsWith(nil)
	fresh := renewedGrant(now.Add(-time.Hour), 24*time.Hour)
	if RenewalDue(fresh, "h", settings, now) {
		t.Error("fresh lease renewed")
	}
	if !RenewalDue(fresh, "other", settings, now) {
		t.Error("changed groups not renewed")
	}
	if !RenewalDue(renewedGrant(now.Add(-13*time.Hour), 24*time.Hour), "h", settings, now) {
		t.Error("less than half left not renewed")
	}
	reset := settingsWith(func(s *visibility.KubectlSettings) { s.LeaseResetBefore = now.Add(-time.Minute) })
	if !RenewalDue(fresh, "h", reset, now) {
		t.Error("reset lease not renewed at once")
	}
	// The lease was lengthened to 30 days: the written end (24 h) is near.
	longer := settingsWith(func(s *visibility.KubectlSettings) { s.LeaseHours = 30 * 24 })
	if !RenewalDue(renewedGrant(now.Add(-20*time.Hour), 24*time.Hour), "h", longer, now) {
		t.Error("lengthened lease not picked up")
	}

	short := settingsWith(func(s *visibility.KubectlSettings) { s.IdleDays = 1 })
	if !ActivityDue(&Grant{LastActivityAt: now.Add(-13 * time.Hour)}, short, now) {
		t.Error("activity older than idle/2 not recorded")
	}
	if ActivityDue(&Grant{LastActivityAt: now.Add(-time.Hour)}, settings, now) {
		t.Error("recent activity recorded again")
	}
	if !ActivityDue(nil, settings, now) {
		t.Error("missing grant reported as active")
	}
}
