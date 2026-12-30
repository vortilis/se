// access_store.go defines the private rotating Kubernetes access credential
// contract. Payloads never enter registration or public catalog projections.
package registry

import (
	"context"
	"errors"
	"fmt"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"

	"vortilis.com/vorpilot/internal/clusteraccess"
)

var (
	ErrAccessCredentialStale      = errors.New("access credential rotation is stale")
	ErrAccessCredentialRevoked    = clusteraccess.Mark(clusteraccess.ErrRevoked, "access credential epoch is tombstoned")
	ErrAccessRegistrationReplaced = errors.New("access credential registration incarnation changed")
	// ErrAccessCredentialNotNewer is the stale rotation whose credential
	// expires no later than the current one — a lowered token TTL, until the
	// current credential is close enough to its end. The current one keeps
	// serving, so the publisher only has to try again later. It is an
	// ErrAccessCredentialStale.
	ErrAccessCredentialNotNewer = fmt.Errorf("%w: the new credential expires no later than the current one", ErrAccessCredentialStale)
	// ErrClusterNotRegistered: the registry has no registration of the cluster
	// (never enrolled, or deleted) — unlike a registered cluster whose credential
	// is not there yet. The registry service answers it with
	// tunnelwire.ReasonClusterNotRegistered; Scout's access cache turns the
	// reason back into this error, and the provider into the core's
	// missing-cluster error, so such a key reads exactly like a hidden cluster.
	ErrClusterNotRegistered = errors.New("cluster is not registered")
)

const AccessCredentialSchemaVersion uint32 = 1

type AccessCredentialState string

const (
	AccessCredentialStateCurrent   AccessCredentialState = "current"
	AccessCredentialStateTombstone AccessCredentialState = "tombstone"
)

// AccessCredentialInput contains only spoke-owned Kubernetes API material.
// Cluster identity and route coordinates are derived from authenticated state.
type AccessCredentialInput struct {
	APIHost       string
	APIPort       uint32
	TLSServerName string
	CABundlePEM   []byte
	BearerToken   string
	ExpiresAt     time.Time
	Audience      string
}

// AccessCredential is returned only through the private mTLS registry API.
// AgentCAKeyHash remains an internal storage fence and is deliberately omitted
// from the protobuf descriptor.
type AccessCredential struct {
	SchemaVersion       uint32
	ClusterID           string
	ResourceVersion     string
	State               AccessCredentialState
	AccessRevision      uint64
	IdentityRevision    uint64
	LifecycleGeneration uint64
	AgentCAKeyHash      string
	RouteHost           string
	APIHost             string
	APIPort             uint32
	TLSServerName       string
	CABundlePEM         []byte
	BearerToken         string
	ExpiresAt           time.Time
	Audience            string
}

// AccessCredentialSnapshot is an exact-name Secret list snapshot suitable for
// race-free list/watch startup. A missing credential still carries the list RV
// and a synthetic revision-zero tombstone used only to clear a resyncing cache.
type AccessCredentialSnapshot struct {
	Credential      AccessCredential
	Present         bool
	ResourceVersion string
	RegistrationUID string
}

// AccessCredentialStore owns publish, read, watch, and durable invalidation.
type AccessCredentialStore interface {
	PublishAccessCredential(context.Context, AgentPrincipal, AccessCredentialInput) (AccessCredential, error)
	GetAccessCredential(context.Context, string) (AccessCredential, error)
	SnapshotAccessCredential(context.Context, string) (AccessCredentialSnapshot, error)
	WatchAccessCredential(context.Context, string, string) (watch.Interface, error)
	WatchAccessCredentialRegistration(context.Context, string, string) (watch.Interface, error)
	DecodeAccessCredential(context.Context, runtime.Object, watch.EventType, string) (AccessCredential, error)
}

type AccessCredentialPublisher interface {
	PublishAccessCredential(context.Context, AgentPrincipal, AccessCredentialInput) (AccessCredential, error)
}

// AccessCredentialReconciler durably clears payloads whose trust fence no
// longer matches registration or the active agent CA public key.
type AccessCredentialReconciler interface {
	SetCurrentAgentCAKeyHash(string)
	ReconcileAccessCredentials(context.Context, int64) error
}
