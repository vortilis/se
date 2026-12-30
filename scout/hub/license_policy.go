// license_policy.go adapts the license Resolver to the server's
// DeploymentPolicy: the license interceptors, the block state the
// StreamGate refuses by, and the transition into the block that closes every
// stream. A hub is never blocked: the block is what stops a
// process put together without licensing.
package hub

import (
	"google.golang.org/grpc"

	"vortilis.com/vorpilot/internal/enterprise/licensing"
	"vortilis.com/vorpilot/internal/server"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// licenseDeploymentPolicy is server.DeploymentPolicy over a Resolver.
type licenseDeploymentPolicy struct {
	resolver *licensing.Resolver
	log      *logpkg.Logger
}

var _ server.DeploymentPolicy = licenseDeploymentPolicy{}

// newLicenseDeploymentPolicy returns the policy; nil resolver = none (a typed
// nil must not reach the interface).
func newLicenseDeploymentPolicy(resolver *licensing.Resolver, log *logpkg.Logger) server.DeploymentPolicy {
	if resolver == nil {
		return nil
	}
	return licenseDeploymentPolicy{resolver: resolver, log: log}
}

func (p licenseDeploymentPolicy) UnaryInterceptor() grpc.UnaryServerInterceptor {
	return licensing.LicenseUnaryInterceptor(p.resolver, p.log)
}

func (p licenseDeploymentPolicy) StreamInterceptor() grpc.StreamServerInterceptor {
	return licensing.LicenseStreamInterceptor(p.resolver, p.log)
}

func (p licenseDeploymentPolicy) Blocked() bool { return p.resolver.IsDeploymentBlocked() }

// OnBlocked runs fn on every license state change that leaves the deployment
// blocked.
func (p licenseDeploymentPolicy) OnBlocked(fn func()) {
	p.resolver.OnStateChange(func(_, _ licensing.LicenseState) {
		if p.resolver.IsDeploymentBlocked() {
			fn()
		}
	})
}
