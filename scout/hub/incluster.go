// incluster.go reads the process's own cluster: the clientset of the pod's
// ServiceAccount, its rest.Config and POD_NAMESPACE. Leader election, the
// visibility policy, the license's Secret storage and cluster identity, the
// port-forward authority's TokenReviews and kubectl access live there. The
// open core reaches its own cluster only as a kubeconfig cluster and builds no
// client of the pod's ServiceAccount: the extension reads it once per process
// and hands it to its parts through the deps below, which tests fill with
// fakes.
package hub

import (
	"errors"
	"os"
	"sync"

	k8sclient "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"vortilis.com/vorpilot/internal/app"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// inClusterEnv is the process's in-cluster environment: all empty outside a
// cluster, and when the clientset failed to build.
type inClusterEnv struct {
	InCluster       k8sclient.Interface
	InClusterConfig *rest.Config // the config InCluster was built from
	PodNamespace    string       // POD_NAMESPACE; never empty inside a cluster
}

// errNoPodNamespace stops a process that runs inside a cluster and does not
// know its namespace. The namespace is part of the hub's identity (HWID) and
// where its Secrets and leases live: a guessed one would bind the license to
// another hub's identity and look for this hub's Secrets in the wrong place.
var errNoPodNamespace = errors.New("POD_NAMESPACE is not set: inside a cluster the hub needs the name of its own " +
	"namespace (the VorPilot Server chart sets it from metadata.namespace)")

// readInCluster reads the in-cluster environment: empty outside a cluster.
func readInCluster(log *logpkg.Logger) (inClusterEnv, error) {
	restCfg, err := rest.InClusterConfig()
	if err != nil {
		return inClusterEnv{}, nil
	}
	return inClusterEnvOf(restCfg, os.Getenv("POD_NAMESPACE"), log)
}

// inClusterEnvOf is the environment of a process inside a cluster: restCfg is
// its own cluster's config, namespace its POD_NAMESPACE. A clientset that fails
// to build is a real misconfiguration: it is warned, and the process continues
// as if outside a cluster — the license has no cluster identity then, so a
// license that needs one is invalid.
func inClusterEnvOf(restCfg *rest.Config, namespace string, log *logpkg.Logger) (inClusterEnv, error) {
	if namespace == "" {
		return inClusterEnv{}, errNoPodNamespace
	}
	clientset, err := k8sclient.NewForConfig(restCfg)
	if err != nil {
		if log != nil {
			log.TypedWarnf(logpkg.LogTypeSystem, "InClusterConfig OK but clientset failed: %v — continuing without the in-cluster client", err)
		}
		return inClusterEnv{}, nil
	}
	return inClusterEnv{InCluster: clientset, InClusterConfig: restCfg, PodNamespace: namespace}, nil
}

// inClusterCache reads the environment once: it does not change while the
// process runs, and Prepare, License and PortForward share one clientset.
type inClusterCache struct {
	once sync.Once
	read func(*logpkg.Logger) (inClusterEnv, error)
	env  inClusterEnv
	err  error
}

// get is the environment, read on first use; the error of that read is every
// caller's.
func (c *inClusterCache) get(log *logpkg.Logger) (inClusterEnv, error) {
	c.once.Do(func() { c.env, c.err = c.read(log) })
	return c.env, c.err
}

// processInCluster is the process's cache.
var processInCluster = &inClusterCache{read: readInCluster}

// inClusterOnce is the process's in-cluster environment, read on first use.
func inClusterOnce(log *logpkg.Logger) (inClusterEnv, error) { return processInCluster.get(log) }

// hubPrepareDeps, hubLicenseDeps and hubPortForwardDeps are the core's deps
// with the in-cluster environment.
type (
	hubPrepareDeps struct {
		app.PrepareDeps
		inClusterEnv
	}
	hubLicenseDeps struct {
		app.LicenseDeps
		inClusterEnv
	}
	hubPortForwardDeps struct {
		app.PortForwardDeps
		inClusterEnv
	}
)
