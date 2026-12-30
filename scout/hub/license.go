// license.go is the license of a VorPilot Server process: Extension
// implements app.LicenseProvider, and licensingLicense is app.License over the
// licensing package. The core asks it
// for the deployment policy, the diagnostics and the license service,
// and starts and stops it (license_lifecycle.go); this extension reads whether
// the hub works itself (Active: whom ClusterManager impersonates).
// The seat limit, the port-forward grant
// and the deployment block are read by hub port-forward's authority policy as
// pfauthority.Entitlement (portforward.go).
//
// The fingerprint provider is built here too: on Server the identity is the
// kube-system namespace UID with the hub's own namespace, so there is one exactly when
// the process has an in-cluster clientset (incluster.go; none when it failed to
// build).
package hub

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	k8sclient "k8s.io/client-go/kubernetes"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/fingerprint"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/leadership"
	"vortilis.com/vorpilot/internal/enterprise/licenseservice"
	"vortilis.com/vorpilot/internal/enterprise/licensing"
	"vortilis.com/vorpilot/internal/enterprise/licensingconfig"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/server"
	"vortilis.com/vorpilot/internal/service"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

var _ app.LicenseProvider = Extension{}

// License builds the process's license. The license's settings (licensingconfig)
// are read from the process environment here, not by the core's config.Load; an
// invalid one stops the process.
func (Extension) License(deps app.LicenseDeps) (app.License, error) {
	// An instance that is not this extension's would give the license no
	// leader election: its validators would run on every replica.
	if deps.Instance != nil && partsOf(deps.Instance) == nil {
		return nil, errors.New("license: the App's instance is not VorPilot Server's")
	}
	settings := licensingconfig.Load(config.ProcessEnv())
	if err := settings.Validate(); err != nil {
		return nil, fmt.Errorf("invalid licensing config: %w", err)
	}
	// The App's instance carries the environment Prepare read; a process
	// without one (the tunnel gateway, kube-proxy) reads the same cache.
	var env inClusterEnv
	if in := instanceOf(deps.Instance); in != nil {
		env = in.inCluster
	} else {
		var err error
		if env, err = inClusterOnce(deps.Log); err != nil {
			return nil, err
		}
	}
	license := newLicensingLicense(hubLicenseDeps{LicenseDeps: deps, inClusterEnv: env}, *settings)
	// The instance's session authority reads the seat limit from it (Wire).
	if in := instanceOf(deps.Instance); in != nil {
		in.license = license
	}
	return license, nil
}

// licenseEnv is what building the licensing subsystem needs from the process:
// the cluster identity, and the in-cluster client and namespace of the Secrets.
type licenseEnv struct {
	provider  fingerprint.FingerprintProvider // nil outside a cluster: no identity
	client    k8sclient.Interface             // nil outside a cluster
	namespace string                          // the pod's namespace; empty outside a cluster
}

func newLicenseEnv(deps hubLicenseDeps) licenseEnv {
	env := licenseEnv{client: deps.InCluster, namespace: deps.PodNamespace}
	if deps.InCluster != nil {
		env.provider = fingerprint.NewClusterProvider(deps.InCluster, deps.PodNamespace, deps.Log)
	}
	return env
}

// licensingLicense is app.License over the licensing package.
type licensingLicense struct {
	deps     licensingDeps
	env      licenseEnv
	cfg      *config.Config
	settings licensingconfig.Config
	leases   *leadership.LeaseManager
	// guard is the instance's OIDC guard settings (nil without a guard or an
	// instance): who may change the license. perimeter is the report-only
	// flag the diagnostics carry.
	guard     *oidcconfig.Config
	perimeter bool
	log       *logpkg.Logger
	leaseCap  leaseCap

	mu       sync.Mutex         // guards the lifecycle below (Start and Stop may race)
	run      licenseRun         // idle → running → stopped; never back
	cancel   context.CancelFunc // set by Start
	stops    []licenseStop      // what Start ran, in start order
	tickDone <-chan struct{}    // closes when the expiry tick has stopped
}

func newLicensingLicense(deps hubLicenseDeps, settings licensingconfig.Config) *licensingLicense {
	env := newLicenseEnv(deps)
	leases := leasesOf(deps.Instance)
	l := &licensingLicense{
		deps:     buildLicensing(deps.Config, &settings, env, leases, deps.Log),
		env:      env,
		cfg:      deps.Config,
		settings: settings,
		leases:   leases,
		log:      deps.Log,
	}
	if parts := partsOf(deps.Instance); parts != nil {
		l.guard, l.perimeter = parts.oidcCfg, parts.perimeter
	}
	return l
}

// leasesOf is the instance's leader election, nil without one —
// Desktop, the consumer roles, outside a cluster.
func leasesOf(i app.Instance) *leadership.LeaseManager {
	if parts := partsOf(i); parts != nil {
		return parts.leases
	}
	return nil
}

// Active reports whether the hub works, under a license or free:
// impersonation is entitled exactly while it does
// (impersonationconfig), so a hub without a license still acts as its
// callers and never as itself. False for a nil license (none built).
func (l *licensingLicense) Active() bool { return l != nil && l.deps.resolver.IsActive() }

// licenseActive is Active of a license read through the core's app.License;
// false for none or another kind.
func licenseActive(license app.License) bool {
	active, ok := license.(interface{ Active() bool })
	return ok && active.Active()
}

func (l *licensingLicense) PortForwardAllowed() bool { return l.deps.resolver.PortForwardAllowed() }
func (l *licensingLicense) Blocked() bool            { return l.deps.resolver.IsDeploymentBlocked() }
func (l *licensingLicense) MaxUsers() int            { return l.deps.resolver.MaxUsers() }

func (l *licensingLicense) OnChange(fn func()) {
	l.deps.resolver.OnStateChange(func(_, _ licensing.LicenseState) { fn() })
}

func (l *licensingLicense) DeploymentPolicy() server.DeploymentPolicy {
	return newLicenseDeploymentPolicy(l.deps.resolver, l.log)
}

func (l *licensingLicense) Diagnostics() service.LicenseDiagnostics {
	return licenseservice.NewLicenseDiagnostics(l.deps.resolver, l.env.provider,
		licensing.DeploymentFlags{OIDC: l.perimeter, UIHidden: l.settings.UIHidden})
}

// seats is how many users may hold a seat now; 0 = unlimited, which only a
// signed license says. A nil license (none built) gives the free seats.
func (l *licensingLicense) seats() int {
	if l == nil {
		return licensing.FreeSeats
	}
	return l.deps.resolver.MaxUsers()
}

// kubectlLeaseCapHours is the longest kubectl lease the hub gives now: without a
// license licensing.FreeLeaseHours, else 0, the policy's.
func (l *licensingLicense) kubectlLeaseCapHours() int {
	if l == nil {
		return licensing.FreeLeaseHours
	}
	return l.leaseCap.hours(l.deps.resolver.Licensed() != nil,
		l.deps.manager != nil && l.deps.manager.State() != licensing.StateNoLicense, time.Now())
}

// leaseCapDelay is how long a hub is without its license before kubectl leases
// are capped.
const leaseCapDelay = 10 * time.Minute

// leaseCap says when kubectl leases are capped. A license may be missing for a
// moment — while its key is replaced, or its Secret or the cluster's identity
// cannot be read — and a lease cut or written short then is not given back, so
// the cap waits for leaseCapDelay. A hub that has had no license since it
// started is capped at once. The leader asks at least once a minute (LeaseKeeper).
type leaseCap struct {
	mu sync.Mutex
	// licensed is when the hub was last seen with a license, or first seen
	// holding one that is not in force; zero for a hub without any.
	licensed time.Time
}

func (c *leaseCap) hours(inForce, held bool, now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if inForce || (held && c.licensed.IsZero()) {
		c.licensed = now
	}
	if inForce || (!c.licensed.IsZero() && now.Sub(c.licensed) < leaseCapDelay) {
		return 0
	}
	return licensing.FreeLeaseHours
}

// lost reports that the hub holds a license that gives it no seats — refused,
// over, out of contact, unreadable — and runs free instead. With licensing kept
// out of the UI the metric over it is what tells an operator.
func (l *licensingLicense) lost() bool {
	return l != nil && l.deps.manager != nil && l.deps.manager.State() == licensing.StateInvalid
}

func (l *licensingLicense) RegisterServices(r app.Registrar) error {
	lic := l.deps
	svc := licenseservice.NewLicenseService(
		lic.manager, lic.platformProvider, lic.fileStorage, l.env.provider, lic.k8sSecretStorage, l.log)
	// Everything that changes the license is admin-only; without the guard it is refused.
	svc.SetAdminConfig(l.guard)
	return r.RegisterService(&sescoutv1.LicenseService_ServiceDesc, svc)
}
