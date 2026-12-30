// health_probe.go is the network half of the leader's health check of an
// agent cluster: up to three requests through the gateway tunnel with the
// agent's access credential (base, never impersonated); L1 to L3 are the layers
// of health_classify.go:
//
//  1. GET /readyz — the tunnel dials (L1), the cluster's Kubernetes API
//     answers and is ready (L2), the access credential authenticates (L3);
//  2. SelfSubjectAccessReview "impersonate users" and
//  3. SelfSubjectAccessReview "impersonate groups" — the access
//     ServiceAccount still holds the only permission the data path relies on
//     (L3). Only when the monitor asks for them (reviews): the permission
//     rarely changes, and these two creates were two thirds of the checks'
//     requests to every cluster.
//
// The probe reports what it saw (AgentHealthObservation), not what it means:
// classification into tunnel / gateway / API / auth / RBAC / access reasons
// is health_classify.go, the schedule health_monitor.go.
//
// TRANSPORT. The client owns a private transport
// (kubernetes.CapturePrivateTransport): its rest.Config carries the tunnel
// Dial, and a shared client-go transport would never be evicted. Each probe
// dials the tunnel afresh and keeps nothing open afterwards:
//   - idle connections are closed before the probe, since an HTTP/2
//     connection kept from the previous check would hide a tunnel that died
//     in between and turn a dial failure (L1) into a request timeout;
//   - they are closed again after it, so a healthy cluster holds no tunnel
//     (and no slot of the leader's tunnel connection limit) between checks;
//   - every dial is bound to the probe that asked for it
//     (kubernetes.ScopedDial): a dial outliving a timed-out probe would hold
//     its tunnel slot until the connect timeout.
//
// One dial per check at the check interval is the price. The monitor learns
// which hop a timed-out dial was waiting on from a trace in the probe context
// (remotecluster.DialTrace): context values reach the dial.
package catalog

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"

	authorizationv1 "k8s.io/api/authorization/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clientset "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"vortilis.com/vorpilot/internal/kubernetes"
)

// Agent health probe steps, in order. A failed step ends the probe.
const (
	AgentHealthStepReadyz            = "readyz"
	AgentHealthStepImpersonateUsers  = "impersonate users"
	AgentHealthStepImpersonateGroups = "impersonate groups"
	agentHealthImpersonateVerb       = "impersonate"
	agentHealthReadyzPath            = "/readyz"
)

// AgentHealthObservation is the outcome of one probe. The zero value (Step
// empty) is a healthy cluster.
type AgentHealthObservation struct {
	// Step is the first step that failed; empty when all passed.
	Step string
	// Status is the HTTP status the failed step got (0: no response at all).
	Status int
	// Err is the request error of the failed step (transport or API status);
	// nil when the step got a well-formed but negative answer (Denied).
	Err error
	// Denied: an impersonation review answered allowed=false.
	Denied bool
	// Reason is the authorizer's reason for a denied review, if any.
	Reason string
}

// Healthy reports whether every step passed.
func (o AgentHealthObservation) Healthy() bool { return o.Step == "" }

// AgentHealthClient probes one agent cluster; with reviews the probe also runs
// the impersonation reviews. Probe and Close are not called concurrently; the
// owner calls Close exactly once (idempotent) when it drops the client, which
// releases its private transport.
type AgentHealthClient interface {
	Probe(ctx context.Context, reviews bool) AgentHealthObservation
	Close()
}

// HealthConfigSource is the core surface probe clients are built from
// (*kubernetes.ClusterManager).
type HealthConfigSource interface {
	GetExecRestConfig(ctx context.Context, clusterID string, intent kubernetes.ExecIntent) (*rest.Config, error)
}

var _ HealthConfigSource = (*kubernetes.ClusterManager)(nil)

// ConfigHealthClients builds probe clients from the core's background
// configs; it is the HealthClients of a running hub.
type ConfigHealthClients struct {
	Configs HealthConfigSource
}

var _ HealthClients = ConfigHealthClients{}

// NewAgentHealthClient builds the probe client of clusterID through the eager
// background path (GetExecRestConfig → remote provider for rc-*). ctx bounds
// the build only; each Probe is bounded by its own ctx. An access credential
// that cannot be resolved (revoked, expired) surfaces here as the error.
func (c ConfigHealthClients) NewAgentHealthClient(ctx context.Context, clusterID string) (AgentHealthClient, error) {
	restConfig, err := c.Configs.GetExecRestConfig(ctx, clusterID, kubernetes.ExecIntentBackground)
	if err != nil {
		return nil, fmt.Errorf("build health client for %s: %w", clusterID, err)
	}
	if restConfig == nil {
		return nil, fmt.Errorf("build health client for %s: no rest config", clusterID)
	}
	// Race-safe: GetExecRestConfig returns a per-call copy.
	closeIdle := kubernetes.CapturePrivateTransport(restConfig)
	if restConfig.Dial != nil {
		restConfig.Dial = kubernetes.ScopedDial(restConfig.Dial)
	}
	httpClient, err := rest.HTTPClientFor(restConfig)
	if err != nil {
		return nil, fmt.Errorf("create health client for %s: %w", clusterID, err)
	}
	client, err := clientset.NewForConfigAndClient(restConfig, httpClient)
	if err != nil {
		closeIdle()
		return nil, fmt.Errorf("create health client for %s: %w", clusterID, err)
	}
	return &agentHealthClient{api: client, closeIdle: closeIdle}, nil
}

type agentHealthClient struct {
	api       clientset.Interface
	closeIdle func()
	closeOnce sync.Once
}

func (c *agentHealthClient) Probe(ctx context.Context, reviews bool) AgentHealthObservation {
	c.closeIdle()       // dial the tunnel afresh (see TRANSPORT)
	defer c.closeIdle() // and hold no tunnel until the next check
	scope, end := context.WithCancel(ctx)
	defer end() // runs first: ends the dials still in flight
	return probeAgentHealth(kubernetes.WithDialScope(scope), c.api, reviews)
}

func (c *agentHealthClient) Close() {
	c.closeOnce.Do(c.closeIdle)
}

// probeAgentHealth runs the steps against api: /readyz, then the reviews when
// asked for.
func probeAgentHealth(ctx context.Context, api clientset.Interface, reviews bool) AgentHealthObservation {
	var status int
	result := api.Discovery().RESTClient().Get().AbsPath(agentHealthReadyzPath).Do(ctx)
	result.StatusCode(&status)
	// A 403 still proves what /readyz is asked for — the API answered and
	// authenticated the credential; only its authorizer withholds readyz (a
	// hardened cluster without system:public-info-viewer). The impersonation
	// reviews below decide when they run; a check without them counts the 403
	// as healthy until the next one that reviews.
	if err := result.Error(); err != nil && status != http.StatusForbidden {
		return AgentHealthObservation{Step: AgentHealthStepReadyz, Status: status, Err: err}
	}
	if !reviews {
		return AgentHealthObservation{}
	}
	for _, check := range []struct{ step, resource string }{
		{AgentHealthStepImpersonateUsers, "users"},
		{AgentHealthStepImpersonateGroups, "groups"},
	} {
		if observation := reviewImpersonation(ctx, api, check.step, check.resource); !observation.Healthy() {
			return observation
		}
	}
	return AgentHealthObservation{}
}

// reviewImpersonation asks whether the access ServiceAccount may impersonate
// resource cluster-wide — the permission the data path uses for every user
// request.
func reviewImpersonation(ctx context.Context, api clientset.Interface, step, resource string) AgentHealthObservation {
	review := &authorizationv1.SelfSubjectAccessReview{
		Spec: authorizationv1.SelfSubjectAccessReviewSpec{
			ResourceAttributes: &authorizationv1.ResourceAttributes{Verb: agentHealthImpersonateVerb, Resource: resource},
		},
	}
	answer, err := api.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, review, metav1.CreateOptions{})
	if err != nil {
		return AgentHealthObservation{Step: step, Status: apiStatusCode(err), Err: err}
	}
	if !answer.Status.Allowed {
		return AgentHealthObservation{Step: step, Denied: true, Reason: answer.Status.Reason}
	}
	return AgentHealthObservation{}
}

// apiStatusCode extracts the HTTP status of an API status error (0 otherwise).
func apiStatusCode(err error) int {
	var status apierrors.APIStatus
	if errors.As(err, &status) {
		return int(status.Status().Code)
	}
	return 0
}
