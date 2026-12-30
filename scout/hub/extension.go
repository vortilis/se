// Package hub wires VorPilot Server's hub features into a Scout process through
// the core's app.Extension: leader election and the OIDC guard
// (auth.go), the cluster catalog and the agents, the
// cluster visibility policy and kubectl access through the
// hub, on main Scout and scout-pf; and the processes that build no
// App — the kube-proxy, the agent and the tunnel gateway (roles.go).
//
// In the comments of this package a "licensed" Scout is one started with
// SCOUT_LICENSING_REQUIRED=true: VorPilot Server, whether or not the hub has a
// license key. An "unlicensed" one is VorPilot Server CE's.
//
// extension.go is the app.Extension itself:
//   - Prepare runs before the core allocates anything. It returns nothing for
//     Desktop (the free core: no gate, no services, clients get
//     Unimplemented); the processes of roles.go never build an App, the
//     tunnel gateway check there is only a guard. It refuses Server CE — an
//     unlicensed main Scout or scout-pf in a cluster runs the open core's
//     image. Elsewhere it loads the OIDC guard's settings first
//     (oidc_settings.go: validated where the core requires the guard), the
//     catalog's and the visibility policy's settings (validated) and leader
//     election's (clamped) —
//     hub_settings.go —, loads and validates hub port-forward's SCOUT_PF_*
//     (portforward.go), kubectl access's
//     SCOUT_KUBE_ACCESS_* (kubeaccess.go), the agents' SCOUT_AGENT_* /
//     SCOUT_GATEWAY_* (agent_settings.go), impersonation's
//     (impersonationconfig) and the hub's chart sources' (helmsources),
//     installs the agent error classifiers, builds the
//     pod's policy Store when visibility applies (visibility.go, not started),
//     leader election where it decides to run one (auth.go electsLeader, not
//     started) and the OIDC guard (auth.go), and returns an instance;
//   - the instance tells the core whether it starts ClusterManager itself (on
//     the leader), builds the server access registry on a licensed main Scout
//     (AccessRegistry), gives the core the links of the public chain
//     (Interceptors), and frees its parts on a construction error (Release);
//   - Wire first installs the caller credential on ClusterManager (whom it acts
//     as: the verified caller, with a license and without — the same one the
//     access registry was given), then hands the agent switch to the core's
//     runtime config and the agent discovery timing to ClusterManager, serves
//     the Admins area "Global variables" (admin_vars.go: the core's rows and
//     those of the settings Prepare loaded), starts ClusterManager on the
//     leader, registers HubSessionService (the caller's session), builds the
//     agents and the catalog and attaches them to the core's services
//     (agents.go, clusters.go, credentials.go), the closer of the sessions of
//     users who lost a group (sessiongroups.go), then the policy
//     (visibility.go), kubectl access (kubeaccess.go) and the hub's own chart
//     sources (helm_sources.go), and returns one runtime: it starts them in
//     that order with leader election last, stops the verifier and leader
//     election first and the rest in the reverse order, and closes the agent
//     clients last;
//   - RunRole runs the kube-proxy, the agent and the tunnel gateway (roles.go).
//
// Extension also provides the license (license.go) and hub
// port-forward's control plane (portforward.go).
package hub

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/helmsources"
	"vortilis.com/vorpilot/internal/enterprise/hubcrds"
	"vortilis.com/vorpilot/internal/enterprise/impersonationconfig"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccessconfig"
	"vortilis.com/vorpilot/internal/enterprise/leadership"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/enterprise/remotecluster"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
	"vortilis.com/vorpilot/internal/enterprise/rpc"
	"vortilis.com/vorpilot/internal/enterprise/serverscope"
	"vortilis.com/vorpilot/internal/enterprise/updatecheck"
	"vortilis.com/vorpilot/internal/enterprise/usergroups"
	"vortilis.com/vorpilot/internal/enterprise/usergroupsconfig"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/k8sstatus"
	"vortilis.com/vorpilot/internal/kubernetes/access"
	"vortilis.com/vorpilot/internal/server"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// Extension is the Server app.Extension. It holds no state: everything per App
// lives in the instance Prepare returns.
type Extension struct{}

var (
	_ app.Extension       = Extension{}
	_ app.AppRoleProvider = Extension{}
)

// BuildsApp implements app.AppRoleProvider: scout-pf builds an App beside the
// main Scout; the core knows the role only through this answer.
func (Extension) BuildsApp(role config.ProcessRole) bool { return role == pfconfig.Role }

// errServerCENotThisBinary refuses a VorPilot Server Scout set up unlicensed inside
// a cluster — Server CE, which is the open core's own image.
// Running it here would serve nothing: the deployment block turns every data
// call away.
var errServerCENotThisBinary = errors.New("this is the Scout of VorPilot Server and needs " +
	"SCOUT_LICENSING_REQUIRED=true inside a cluster; Server CE runs the open core's image " +
	"(vorpilot-scout-ce), installed with the open core's own chart vpce")

// Prepare implements app.Extension.
func (Extension) Prepare(deps app.PrepareDeps) (app.Instance, error) {
	if !preparesInstance(deps.Config) {
		return nil, nil // the cluster is not read where nothing uses it
	}
	env, err := inClusterOnce(deps.Log)
	if err != nil {
		return nil, err
	}
	return prepare(hubPrepareDeps{PrepareDeps: deps, inClusterEnv: env})
}

// preparesInstance is false where the extension does not apply: no config,
// embedded Scout, the tunnel gateway.
func preparesInstance(cfg *config.Config) bool {
	return cfg != nil && !cfg.Embedded && !agentconfig.IsTunnelGatewayRole(cfg)
}

// prepare is Prepare with the process's in-cluster environment.
func prepare(deps hubPrepareDeps) (app.Instance, error) {
	cfg := deps.Config
	if !preparesInstance(cfg) {
		return nil, nil
	}
	if err := refuseServerCE(cfg, deps.InCluster != nil); err != nil {
		return nil, err
	}
	env := config.ProcessEnv()
	signIn, err := loadOIDCSettings(cfg, deps.Authenticate, env)
	if err != nil {
		return nil, err
	}
	hub, err := loadHubSettings(cfg, env)
	if err != nil {
		return nil, err
	}
	portForward, err := loadPortForwardSettings(cfg.ProcessRole)
	if err != nil {
		return nil, err
	}
	kubeAccess, err := loadKubeAccessSettings(cfg, env)
	if err != nil {
		return nil, err
	}
	agents, err := loadAgentSettings(cfg, env)
	if err != nil {
		return nil, err
	}
	impersonation := impersonationconfig.Load(env)
	userGroups, err := usergroupsconfig.Load(env)
	if err != nil {
		return nil, fmt.Errorf("invalid user groups config: %w", err)
	}
	userGroupsSource, err := newUserGroupsSource(deps, *userGroups, signIn.guard)
	if err != nil {
		return nil, err
	}
	helmSources, err := helmsources.LoadConfig(env)
	if err != nil {
		return nil, fmt.Errorf("invalid chart sources config: %w", err)
	}
	updateCheck, err := updatecheck.LoadConfig(env)
	if err != nil {
		return nil, fmt.Errorf("invalid update check config: %w", err)
	}
	k8sstatus.SetClassifiers(statusClassifiers()...)
	store, err := newClusterVisibilityStore(deps, signIn.guard, hub.visibility)
	if err != nil {
		return nil, err
	}
	auth, err := buildAuthParts(deps, signIn, hub.leadership)
	if err != nil {
		return nil, err
	}
	if userGroupsSource != nil {
		auth.groups = signInGroups{source: userGroupsSource, policy: store}
	}
	if store != nil { // never a typed nil in the interface
		auth.sessions.SetAccessSource(store)
	}
	return &instance{
		userGroupsSource: userGroupsSource,
		cfg:              cfg, inCluster: deps.inClusterEnv, store: store, auth: auth, hub: hub, portForward: portForward,
		kubeAccess: kubeAccess, agents: agents, impersonation: impersonation,
		impersonationRows: impersonation.AdminVariables(env),
		userGroups:        *userGroups,
		userGroupsRows:    userGroups.AdminVariables(env),
		helmSources:       helmSources,
		helmSourcesRows:   helmSources.AdminVariables(env),
		updateCheck:       updateCheck,
		updateCheckRows:   updateCheck.AdminVariables(env),
	}, nil
}

// refuseServerCE judges every role that builds an App here — the main Scout
// and scout-pf (the kube-proxy, the agent and the tunnel gateway go through
// RunRole; none of them is touched). scout-pf builds its
// own license from the shared configuration, so unlicensed it would serve
// nothing and never turn ready; the chart renders it only for a licensed hub.
// Server CE runs the core's own images; nothing overrides the
// licensing a config asks for. Outside a cluster an unlicensed standalone
// stays allowed, for development.
func refuseServerCE(cfg *config.Config, inCluster bool) error {
	if inCluster && !cfg.LicensingRequired {
		return errServerCENotThisBinary
	}
	return nil
}

// statusClassifiers are the error classifiers of the agent parts; k8sstatus
// runs them after its own sentinels: the credential registry, then
// the agent tunnel.
func statusClassifiers() []k8sstatus.Classifier {
	return []k8sstatus.Classifier{registry.StatusCode, remotecluster.StatusCode}
}

// instance is the per-App part: the pod's policy Store (nil where visibility
// does not apply — no OIDC guard or no in-cluster access) and the leader
// election and OIDC guard (auth.go). The Runtime owns them once Wire
// succeeded; until then Release frees them. remotePF is the remote session
// manager the port-forward provider built before Wire (nil where hub
// port-forward does not run), whose sessions the visibility closure ends.
// hub, portForward, kubeAccess, agents and impersonation are the settings
// Prepare loaded; PortForward and Wire refuse an instance without them.
type instance struct {
	cfg           *config.Config // the App's config Prepare was given
	inCluster     inClusterEnv   // the process's own cluster, as Prepare read it
	store         *visibility.Store
	auth          *authParts
	hub           *hubSettings                // loaded by Prepare: catalog, visibility, leader election
	portForward   *portForwardSettings        // loaded by Prepare, built by PortForward
	kubeAccess    *kubeAccessSettings         // loaded by Prepare, wired by Wire
	agents        *agentSettings              // loaded by Prepare, wired by Wire
	impersonation *impersonationconfig.Config // loaded by Prepare: the caller credential, the access registry
	remotePF      *remotepf.Manager
	license       *licensingLicense // the App's license (Extension.License); nil without one: no seat limit
	// credential is how the process acts as its callers, built once on first
	// use (the access registry comes before Wire, both after the license):
	// one decision for ClusterManager, the registry and kubectl access.
	credential *impersonationconfig.CallerCredential
	// impersonationRows are impersonation's Admins area rows, resolved by
	// Prepare against the environment it loaded them from.
	impersonationRows []adminvars.Row
	// userGroups is whether UserGroups objects apply (Prepare), userGroupsRows
	// its Admins area row; userGroupsSource reads them where they apply
	// (usergroups.go), nil elsewhere.
	userGroups       usergroupsconfig.Config
	userGroupsRows   []adminvars.Row
	userGroupsSource *usergroups.Source
	// helmSources is the setting of the hub's own chart sources (Prepare),
	// helmSourcesRows its Admins area row.
	helmSources     helmsources.Config
	helmSourcesRows []adminvars.Row
	// updateCheck is whether the hub asks for updates (Prepare),
	// updateCheckRows its Admins area row.
	updateCheck     updatecheck.Config
	updateCheckRows []adminvars.Row
}

var (
	_ app.Instance               = (*instance)(nil)
	_ app.AccessRegistryProvider = (*instance)(nil)
)

// AccessRegistry implements app.AccessRegistryProvider: the server access
// registry on a licensed main Scout — where this extension
// impersonates its callers. Not scout-pf nor any dedicated process (agent
// clusters get their scope from the hub's registry, through the
// tunnel), not an unlicensed Scout. Its grants are serverscope's
// binding indexes over the pool; the token-identity switch is
// impersonation's.
func (i *instance) AccessRegistry(deps app.AccessRegistryDeps) *access.Registry {
	if i.cfg == nil || !i.cfg.LicensingRequired || !i.cfg.IsMainRole() {
		return nil
	}
	tokenIdentity := i.impersonation != nil && i.impersonation.TokenIdentity
	backend := impersonationconfig.NewReviewBackend(deps.Backend, i.callerCredential(deps.Log))
	return access.NewGrantedRegistry(backend, serverscope.NewFactory(backend, deps.Pool, tokenIdentity, deps.Log),
		deps.Config, deps.Log)
}

// callerCredential is the instance's caller credential over its license (nil:
// Scout acts as nobody) and impersonation's settings, built on first use. The
// core builds an App on one goroutine, so no lock: the registry and Wire run
// in order there.
func (i *instance) callerCredential(log *logpkg.Logger) *impersonationconfig.CallerCredential {
	if i.credential == nil {
		i.credential = impersonationconfig.NewCallerCredential(i.license.Active, i.impersonation, log)
	}
	return i.credential
}

// StartsClusterManager implements app.Instance: with leader election
// ClusterManager starts on the leader (registerClusterHealth, Wire), never by
// the core; on scout-pf it never starts — the cluster health is the main
// Scout's, and the port-forward data path resolves its clusters without it
// (the core's replica discovery).
func (i *instance) StartsClusterManager() bool { return i.auth.leases != nil || i.auth.portForwardRole }

// adminVariables are the Admins area rows of impersonation's, the catalog's,
// hub port-forward's, the agents' and kubectl access's settings, which Wire
// merges into the registry (admin_vars.go) — impersonation's, the catalog's
// and port-forward's into the core's groups, the agents' group before kubectl
// access's.
func (i *instance) adminVariables() []adminvars.Row {
	rows := append([]adminvars.Row(nil), i.impersonationRows...)
	rows = append(rows, i.userGroupsRows...)
	if i.hub != nil {
		rows = append(rows, i.hub.adminVars...)
	}
	if i.portForward != nil {
		rows = append(rows, i.portForward.adminVars...)
	}
	if i.agents != nil {
		rows = append(rows, i.agents.adminVars...)
	}
	if i.kubeAccess != nil {
		rows = append(rows, i.kubeAccess.adminVars...)
	}
	rows = append(rows, i.helmSourcesRows...)
	return append(rows, i.updateCheckRows...)
}

// Interceptors implements app.Instance.
func (i *instance) Interceptors(policy server.DeploymentPolicy) server.ExtensionInterceptors {
	return i.auth.interceptors(policy)
}

// Release implements app.Instance.
func (i *instance) Release() { i.auth.release() }

// instanceWrapper is an app.Instance wrapping this extension's instance (the
// seam tests do); partsOf follows the chain.
type instanceWrapper interface {
	Unwrap() app.Instance
}

// partsOf is the instance behind the core's app.Instance in the license and
// port-forward deps: nil without one, and for an instance that is not this
// extension's (a wiring bug the callers refuse rather than run without leader
// election).
func partsOf(i app.Instance) *authParts {
	if in := instanceOf(i); in != nil {
		return in.auth
	}
	return nil
}

// instanceOf follows the chain of wrappers to this extension's instance; nil
// without one.
func instanceOf(i app.Instance) *instance {
	for i != nil {
		switch in := i.(type) {
		case *instance:
			return in
		case instanceWrapper:
			i = in.Unwrap()
		default:
			return nil
		}
	}
	return nil
}

// wiring is app.Wiring plus what the instance holds and what Wire built before
// the policy and kubectl access attach: the OIDC guard's settings and leader
// election (nil without them), the
// stream gate (nil without an OIDC guard), the catalog (nil off the
// leader-election roles) and the agent admin service (nil without enrollment
// and on consumer roles), the remote session manager (nil without hub
// port-forward), the hub's, kubectl access's and the agents' settings (always
// set: Wire refuses an instance without them).
type wiring struct {
	app.Wiring
	inClusterEnv
	OIDC         *oidcconfig.Config
	LeaseManager *leadership.LeaseManager
	// UserSessions is the guard's session registry (nil without a guard, like
	// StreamGate; Wiring.Sessions are the exec and port-forward sessions).
	UserSessions       *oidc.SessionRegistry
	StreamGate         *oidc.StreamGate
	Catalog            *catalog.Catalog
	AgentAdmin         *rpc.AgentEnrollmentAdminService
	RemotePortForwards *remotepf.Manager
	Hub                *hubSettings
	KubeAccess         *kubeaccessconfig.Config
	Agents             *agentconfig.Settings
	// HubSession is the caller's session service where the guard runs (nil
	// elsewhere); kubectl access observes its successful answers.
	HubSession *rpc.HubSessionService
	// HubAdmin is the hub admin's service on the main role (nil elsewhere): it
	// ends kubectl leases with the seats it frees.
	HubAdmin *rpc.HubAdminService
	// Seats is the ledger of seats under the license's limit, License what says
	// whether there is one: kubectl access follows both.
	Seats   oidc.SeatRule
	License *licensingLicense
	// CallerCredential is the one ClusterManager acts with; kubectl access
	// stamps its own requests with the same decision (ImpersonationFor).
	CallerCredential *impersonationconfig.CallerCredential
	// UserGroups is the source of users' groups from their UserGroups
	// objects; nil with UserGroups off (kubectl access's leader then drops
	// what objects applied to the grants).
	UserGroups *usergroups.Source
	// UserGroupsWriteTimeout bounds one write of the leader's applier
	// (SCOUT_USER_GROUPS_WRITE_TIMEOUT).
	UserGroupsWriteTimeout time.Duration
}

// fullWiring is w with what the instance holds: its own cluster (kubectl
// access is off without it), the guard's settings, leader election, the stream
// gate, the remote session manager and the settings. Wire adds what it builds.
func (i *instance) fullWiring(w app.Wiring) wiring {
	return wiring{
		Wiring: w, inClusterEnv: i.inCluster, OIDC: i.auth.oidcCfg, LeaseManager: i.auth.leases,
		UserSessions: i.auth.sessions, StreamGate: i.auth.streams,
		RemotePortForwards: i.remotePF, Hub: i.hub, KubeAccess: i.kubeAccess.loaded(),
		CallerCredential: i.callerCredential(w.Log), UserGroups: i.userGroupsSource,
		UserGroupsWriteTimeout: i.userGroups.WriteTimeout,
	}
}

// Wire implements app.Instance. On error it releases what it built (not the
// instance: the core calls Release); the catalog and the cluster-health
// consumer it registered with leader election never run, as leadership does
// not start for an App that failed construction.
func (i *instance) Wire(w app.Wiring) (app.Runtime, error) {
	// Prepare loads them on every instance; without them the hub's parts
	// would run on defaults and kubectl access and the agents would silently
	// answer "not enabled", whatever the environment says.
	if i.hub == nil || i.kubeAccess == nil || i.agents == nil || i.impersonation == nil {
		return nil, errors.New("hub, kubectl access, agent or impersonation settings were not loaded: the extension prepared no instance")
	}
	// Whom ClusterManager acts as: the verified caller, under the configured
	// group prefix, with a license or without one. Before
	// anything is served.
	w.ClusterManager.SetCallerCredential(i.callerCredential(w.Log))
	if w.HelmService != nil {
		w.HelmService.AddReleaseGuard(agentReleaseGuard)
	}
	agents := i.agents.settings
	if err := exposeAgentEnrollment(w, agents); err != nil {
		return nil, err
	}
	if err := configureAgentDiscovery(w.ClusterManager, agents.Discovery); err != nil {
		return nil, err
	}
	// The core loaded w.Config from the process environment, as Prepare did
	// the sections.
	hubAdmin, err := registerHubAdmin(w, i.auth.oidcCfg, config.ProcessEnv(), i.adminVariables(),
		hubAdminSignIn{policy: i.store, groups: i.userGroupsSource})
	if err != nil {
		return nil, err
	}
	seats := i.auth.sessions.SeatRule(i.license.seats)
	if hubAdmin != nil && i.auth.sessions != nil {
		hubAdmin.SetSeats(seats)
	}
	i.auth.registerClusterHealth(w.ClusterManager, w.Log)
	hubSession, err := registerHubSession(w, i.auth.oidcCfg, i.auth.sessions, i.license.seats)
	if err != nil {
		return nil, err
	}
	remote, err := buildRemoteClusterDeps(w.Config, agents.Enrollment, &i.hub.catalog, i.auth.oidcCfg, i.impersonation.GroupPrefix, w.ClusterManager, w.ClusterService,
		w.DiscoveryService, i.auth.leases, i.store != nil, w.Log)
	if err != nil {
		return nil, err
	}
	if remote.adminService != nil {
		if err := w.Registrar.RegisterService(&sescoutv1.AgentEnrollmentAdminService_ServiceDesc, remote.adminService); err != nil {
			remote.close()
			return nil, fmt.Errorf("register agent enrollment admin service: %w", err)
		}
	}
	credentials := buildAgentCredentialLifecycle(agents.Enrollment, remote, w.ClusterManager, w.ClientPool, w.InformerPool,
		w.Sessions, w.AccessRegistry, w.Log)
	sessions := i.sessionGroups(w)
	runtime := &hubRuntime{auth: i.auth, remote: remote, credentials: credentials, sessionGroups: sessions,
		userGroups: newUserGroupsRuntime(i.signInGroups(), i.userGroups.SyncTimeout, i.auth.streams, sessions, w.Log)}
	full := i.fullWiring(w)
	full.Catalog, full.AgentAdmin, full.Agents = remote.catalog, remote.adminService, &agents
	full.HubSession, full.HubAdmin, full.Seats, full.License = hubSession, hubAdmin, seats, i.license
	if runtime.metrics, err = wireHubMetrics(full, registrationSource(remote), i.auth.sessions, i.sessionTTL(), i.license); err != nil {
		runtime.releaseWired()
		return nil, fmt.Errorf("register hub metrics: %w", err)
	}
	if runtime.visibility, err = wireClusterVisibility(full, i.store); err != nil {
		runtime.releaseWired()
		return nil, err
	}
	if runtime.kubeAccess, err = wireKubeAccessHub(full, i.store); err != nil {
		runtime.releaseWired()
		return nil, err
	}
	if runtime.crds, err = newCRDGate(full.InClusterConfig, i.writtenCRDs(full, runtime.kubeAccess != nil), w.Log); err != nil {
		runtime.releaseWired()
		return nil, fmt.Errorf("CRD check client: %w", err)
	}
	// Without kubectl access no applier writes the objects' status: the
	// main Scout's leader does.
	if runtime.kubeAccess == nil && full.Config.IsMainRole() && i.auth.leases != nil {
		if err = runtime.userGroups.writeStatus(full.InClusterConfig, i.userGroups, i.auth.leases); err != nil {
			runtime.releaseWired()
			return nil, err
		}
	}
	if runtime.helmSources, err = wireHelmSources(full, i.helmSources); err != nil {
		runtime.releaseWired()
		return nil, err
	}
	wireUpdateCheck(full, i.updateCheck)
	return runtime, nil
}

// writtenCRDs are the CRDs whose objects this Scout writes, which must fit
// this version before it serves (crd_gate.go): kubectl access's tokens and
// grants where it runs, the UserGroups status on the main role.
func (i *instance) writtenCRDs(full wiring, kubeAccess bool) []hubcrds.Schema {
	var schemas []hubcrds.Schema
	if kubeAccess {
		schemas = append(schemas, hubcrds.KubeAccessTokens, hubcrds.KubeAccessGrants)
	}
	if i.userGroups.Enabled && full.Config.IsMainRole() {
		schemas = append(schemas, hubcrds.UserGroups)
	}
	return schemas
}

// signInGroups is the guard's UserGroups answer (usergroups.go): the source
// and the policy's sign-in section, as Prepare gave the guard.
func (i *instance) signInGroups() signInGroups {
	return signInGroups{source: i.userGroupsSource, policy: i.store}
}

// sessionGroups builds the closer of the sessions of users who lost a group
// where the OIDC guard runs (sessiongroups.go), with
// UserGroups on or off, and installs it for the guard's links; nil without a
// guard.
func (i *instance) sessionGroups(w app.Wiring) *sessionGroups {
	if i.auth.streams == nil {
		return nil
	}
	var groups *signInGroups
	if i.userGroupsSource != nil {
		signIn := i.signInGroups()
		groups = &signIn
	}
	sessions := newSessionGroups(i.auth.streams, sessionClosers{execs: w.Sessions, portForwards: i.remotePF}, w.Sessions, groups, w.Log)
	i.auth.sessionGroups.Store(sessions)
	return sessions
}

// hubRuntime runs every part. All parts are nil-safe, so a part that does not
// apply is simply skipped.
type hubRuntime struct {
	auth          *authParts
	remote        remoteClusterDeps
	credentials   *agentCredentialLifecycle
	sessionGroups *sessionGroups
	userGroups    *userGroupsRuntime
	visibility    *clusterVisibilityRuntime
	kubeAccess    *kubeAccessHubRuntime
	helmSources   *helmSourcesRuntime
	metrics       *hubMetrics
	crds          *crdGate

	stopOnce  sync.Once
	closeOnce sync.Once
}

// Start first waits until the CRDs this Scout writes fit its version
// (crd_gate.go: nothing below writes before, the core opens the gRPC port
// only after Start, and a stop signal while waiting ends the process), then
// runs the closer of the sessions of users who lost a group, so it hears
// every event, then the reads of the policy and of the UserGroups at the same
// time, waiting for the first full list of the latter (usergroups.go) and the
// first read of the former (visibility.go, WaitFirstRead), so that the first
// request already knows whom an administrator blocked. The two waits do not add
// up: scout-pf's liveness probe gives a port that stays closed about 30s. Then
// kubectl access registers the leader's GC; leader
// election starts last, and campaigns only once the policy was read — a leader
// gives seats and port-forwards, and must not give them to a blocked user.
func (r *hubRuntime) Start(ctx context.Context) {
	r.crds.WaitAtStart(ctx)
	r.sessionGroups.Start(ctx)
	reading := time.Now()
	r.visibility.Start(ctx)
	r.userGroups.Start(ctx)
	r.visibility.WaitFirstRead(ctx, policyReadWait-time.Since(reading), r.auth.log)
	r.kubeAccess.Start(ctx)
	r.helmSources.Start(ctx)
	r.metrics.Start(ctx)
	r.auth.startLeadership(ctx, r.visibility.firstRead())
}

// BeginShutdown hands leadership over on the shutdown signal, before the
// shutdown delay (auth.stepDown).
func (r *hubRuntime) BeginShutdown() {
	r.auth.stepDown()
}

// Stop is the first step of the App's shutdown: the OIDC verifier and leader
// election (auth.stopFront), then kubectl access, the policy watch and its
// dispatcher, the agent credential reconciler and the session registry —
// before the license and the sessions.
func (r *hubRuntime) Stop() {
	r.stopOnce.Do(func() {
		r.auth.stopFront()
		r.stopWired()
		r.auth.stopSessions()
	})
}

// Close releases the agent clients after the gRPC server drained: streams to
// agent clusters use them until then.
func (r *hubRuntime) Close() {
	r.closeOnce.Do(r.remote.close)
}

func (r *hubRuntime) stopWired() {
	r.metrics.Stop()
	r.helmSources.Stop()
	r.kubeAccess.Stop()
	r.visibility.Stop()
	r.userGroups.Stop()
	r.sessionGroups.Stop()
	if r.credentials != nil {
		r.credentials.Close()
	}
}

// releaseWired is Wire's error path: what Wire built, nothing started; the
// instance's own parts stay for Release.
func (r *hubRuntime) releaseWired() {
	r.stopWired()
	r.closeOnce.Do(r.remote.close)
}
