// usergroups.go wires UserGroups on the hub: the
// source of users' groups written by the admin's reconciler. Prepare builds it
// where the OIDC guard runs — the main Scout and scout-pf of a licensed
// standalone hub — with SCOUT_USER_GROUPS_ENABLED, whatever kubectl access
// says; the guard takes a user's groups from it, kubectl access's leader
// applies the objects to kubectl grants (kubeaccess.go).
//
// The runtime starts it before anything else and waits for the first full
// list, at most SCOUT_USER_GROUPS_SYNC_TIMEOUT: the core opens the gRPC port only after
// the extension started, so a replica takes no request whose groups could
// still be the token's by mistake. Past the limit it starts anyway and the
// guard answers Unavailable until the list arrives.
//
// The guard asks signInGroups: the user's object, and for a user without one
// the policy's sign-in section (visibility/sign_in.go) — a user who may sign
// in only with an object is refused, as is every user without one while the
// section cannot be read.
//
// A stream keeps the groups it was opened with, so the runtime has the stream
// gate recheck them (oidc/stream_gate_identity.go) against signInGroups: on
// every event of an object, the streams of the user it names and of the user
// its name belongs to; on every new policy, every stream. A stream whose
// groups changed ends with Unavailable and the client opens it again; one
// whose user is now refused ends with the guard's refusal. An exec terminal's
// output cannot be opened again: it ends only when a group it was opened with
// is gone, with the reason, and its session with it. The
// same events have sessiongroups.go close the user's exec sessions and remote
// port-forwards that a lost group, a refusal or a gone object no longer
// allow.
package hub

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"

	scoutv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/enterprise/usergroups"
	"vortilis.com/vorpilot/internal/enterprise/usergroupsconfig"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// groupsChangedStatus ends a stream opened with groups the user no longer has.
var groupsChangedStatus = status.Error(codes.Unavailable, "your groups changed; reconnecting")

// userGroupsApplies is where the guard runs with an in-cluster client: a
// licensed standalone main Scout or scout-pf.
func userGroupsApplies(deps hubPrepareDeps, settings usergroupsconfig.Config, oidcCfg *oidcconfig.Config) bool {
	cfg := deps.Config
	return settings.Enabled && oidcCfg != nil && deps.InClusterConfig != nil && cfg != nil && cfg.LicensingRequired &&
		!cfg.Embedded && (cfg.IsMainRole() || pfconfig.IsRole(cfg))
}

// newUserGroupsSource builds the source where it applies, nil otherwise.
// Nothing is started.
func newUserGroupsSource(deps hubPrepareDeps, settings usergroupsconfig.Config, oidcCfg *oidcconfig.Config) (*usergroups.Source, error) {
	if !userGroupsApplies(deps, settings, oidcCfg) {
		if settings.Enabled {
			deps.Log.TypedWarnf(logpkg.LogTypeAuth, "SCOUT_USER_GROUPS_ENABLED is set, but this process has no OIDC guard or in-cluster client: UserGroups are not read")
		}
		return nil, nil
	}
	client, err := dynamic.NewForConfig(deps.InClusterConfig)
	if err != nil {
		return nil, fmt.Errorf("user groups dynamic client: %w", err)
	}
	source, err := usergroups.NewSource(client, deps.PodNamespace)
	if err != nil {
		return nil, err
	}
	deps.Log.TypedWithFields(logpkg.LogTypeAuth, map[string]any{"namespace": deps.PodNamespace}).
		Info("UserGroups enabled: users' groups come from their objects while they have one")
	return source, nil
}

// errSignInNotLoaded answers a user without an object before the policy is
// read: the guard says "starting" (Unavailable) rather than decide.
var errSignInNotLoaded = errors.New("the sign-in policy is not loaded yet")

// signInGroups is the guard's GroupsSource: the user's UserGroups object, and
// for a user without one the sign-in section of policy (nil without a policy
// store: anyone may sign in).
type signInGroups struct {
	source *usergroups.Source
	policy *visibility.Store
}

func (g signInGroups) GroupsOf(user string) ([]string, bool, error) {
	groups, found, err := g.source.GroupsOf(user)
	if err != nil || found || g.policy == nil {
		return groups, found, err
	}
	snapshot := g.policy.Snapshot()
	if !snapshot.Loaded() {
		return nil, false, errSignInNotLoaded
	}
	signIn, err := snapshot.SignIn()
	if err != nil || signIn.RequiresObject(user) {
		return nil, false, oidc.ErrUserGroupsRequired
	}
	return nil, false, nil
}

// streamCheck is the stream gate's identity check: nil while the groups a
// stream was opened with are still the user's, else the status it ends with.
// A user the guard now refuses loses every stream. An exec terminal's output
// cannot be opened again and ends only when a group it was opened with is
// gone; new groups close any other stream. A source not
// ready yet closes nothing: it refuses no one. A user without an object is
// let through: the token's groups are the guard's, not the source's.
func (g signInGroups) streamCheck(stream oidc.StreamIdentity) error {
	groups, found, err := g.GroupsOf(stream.User)
	if err != nil {
		return oidc.GroupsRefusal(err)
	}
	if stream.Method == scoutv1.SessionService_WatchExecOutput_FullMethodName {
		if (found && (verdict{kind: verdictGroups, groups: groups}).closes(stream.Groups)) || (!found && stream.GroupsFromObject) {
			return terminalGroupsChangedStatus
		}
		return nil
	}
	switch {
	case found && !sameGroups(groups, stream.Groups):
		return groupsChangedStatus
	case !found && stream.GroupsFromObject:
		// The object went away: the identity provider's groups, whatever
		// they are, are not the ones the stream has.
		return groupsChangedStatus
	}
	return nil
}

// sameGroups compares two group lists as sets.
func sameGroups(a, b []string) bool {
	set := make(map[string]bool, len(a))
	for _, group := range a {
		set[group] = true
	}
	other := make(map[string]bool, len(b))
	for _, group := range b {
		if !set[group] {
			return false
		}
		other[group] = true
	}
	return len(other) == len(set)
}

// userGroupsRuntime runs the source and has the stream gate recheck the
// streams of a user whose object changed, and every stream on a new policy;
// the same events go to the sessions' groups (sessiongroups.go). Nil-safe.
type userGroupsRuntime struct {
	source      *usergroups.Source
	policy      *visibility.Store
	streams     *oidc.StreamGate
	sessions    *sessionGroups // nil: no sessions closed (a wiring without the guard's parts)
	syncTimeout time.Duration  // the wait for the first full list at start
	log         *logpkg.Logger
	// status writes the objects' status on the leader where kubectl access is
	// off (writeStatus); its applier does it otherwise.
	status *usergroups.StatusWriter
	leader leaderRunner

	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

// newUserGroupsRuntime installs the stream check and registers the recheck
// with the source; nil without a source. sessions hears the same events.
func newUserGroupsRuntime(groups signInGroups, syncTimeout time.Duration, streams *oidc.StreamGate, sessions *sessionGroups, log *logpkg.Logger) *userGroupsRuntime {
	if groups.source == nil {
		return nil
	}
	streams.SetIdentityCheck(groups.streamCheck)
	// The users the event concerns (objectConcerns): the streams first, so a
	// terminal ends with its reason; the sessions on the worker.
	groups.source.AddListener(func(name, user string) {
		closed := streams.RecheckWhere(objectConcerns(name, user))
		if closed > 0 && log != nil {
			log.TypedInfof(logpkg.LogTypeAuth, "UserGroups %s (%s) changed: closed %d stream(s) opened with groups their user no longer has", name, user, closed)
		}
		sessions.objectChanged(name, user)
	})
	return &userGroupsRuntime{source: groups.source, policy: groups.policy, streams: streams, sessions: sessions, syncTimeout: syncTimeout, log: log}
}

// objectConcerns is whom an event of the object name, for user, concerns: the
// user it names, and the user its name belongs to — an object under alice's
// name that names someone else refuses alice.
func objectConcerns(name, user string) func(owner string) bool {
	return func(owner string) bool {
		return (user != "" && strings.EqualFold(owner, user)) || usergroups.Name(owner) == name
	}
}

// writeStatus has the leader write the objects' status (kubectl access is
// off: no applier does). Call before Start.
func (r *userGroupsRuntime) writeStatus(inCluster *rest.Config, settings usergroupsconfig.Config, leader leaderRunner) error {
	if r == nil || leader == nil {
		return nil
	}
	client, err := dynamic.NewForConfig(inCluster)
	if err != nil {
		return fmt.Errorf("user groups status client: %w", err)
	}
	status, err := usergroups.NewStatusWriter(client, r.source, settings.StatusResync, settings.WriteTimeout, r.log)
	if err != nil {
		return err
	}
	r.status, r.leader = status, leader
	return nil
}

// Start runs the source until parent ends or Stop, after waiting for its
// first full list (syncTimeout). Idempotent.
func (r *userGroupsRuntime) Start(parent context.Context) {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.cancel != nil {
		r.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(parent)
	r.cancel, r.done = cancel, make(chan struct{})
	done := r.done
	r.mu.Unlock()
	var running sync.WaitGroup
	running.Add(1)
	go func() { defer running.Done(); r.source.Run(ctx) }()
	if r.policy != nil {
		changes, unsubscribe := r.policy.Subscribe()
		running.Add(1)
		go func() { defer running.Done(); defer unsubscribe(); r.recheckOnPolicy(ctx, changes) }()
	}
	go func() { running.Wait(); close(done) }()
	if r.status != nil {
		r.leader.RunWhenLeader("user-groups-status", r.status.Run)
	}
	if !r.source.WaitForSync(ctx, r.syncTimeout) && ctx.Err() == nil && r.log != nil {
		r.log.TypedWarnf(logpkg.LogTypeAuth, "UserGroups are not synced after %s: requests are refused as not ready until they are", r.syncTimeout)
	}
}

// recheckOnPolicy rechecks every stream on each new policy, and has every
// user's sessions checked: the sign-in section may now refuse users without
// an object.
func (r *userGroupsRuntime) recheckOnPolicy(ctx context.Context, changes <-chan struct{}) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-changes:
			if closed := r.streams.RecheckAll(); closed > 0 && r.log != nil {
				r.log.TypedInfof(logpkg.LogTypeAuth, "the sign-in policy changed: closed %d stream(s) of users it no longer lets in", closed)
			}
			r.sessions.policyChanged()
		}
	}
}

// Stop ends the source and waits for it. Idempotent.
func (r *userGroupsRuntime) Stop() {
	if r == nil {
		return
	}
	r.mu.Lock()
	cancel, done := r.cancel, r.done
	r.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	<-done
}
