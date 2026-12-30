// status_table_test.go pins the Kubernetes-error → gRPC code table as VorPilot
// Server wires it: k8sstatus with the agent parts' classifiers
// (statusClassifiers). It includes that a cluster 401 maps neither to
// Unauthenticated (the web client signs the user out on it) nor to
// PermissionDenied (read as missing RBAC), that an existing gRPC status keeps
// its code, and that a registry status behind an agent access-credential
// failure never reaches the caller. Clients act on these codes: none of them
// changes.
package hub

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"

	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/enterprise/remotecluster"
	"vortilis.com/vorpilot/internal/k8sstatus"
	"vortilis.com/vorpilot/internal/kubernetes"
)

const (
	statusDirectCluster = "prod"
	statusAgentCluster  = "rc-11111111-2222-3333-4444-555555555555"
)

// wireStatusClassifiers plugs the classifiers in as Prepare does.
func wireStatusClassifiers(t *testing.T) {
	t.Helper()
	k8sstatus.SetClassifiers(statusClassifiers()...)
	t.Cleanup(func() { k8sstatus.SetClassifiers() })
}

func TestStatusCode_Table(t *testing.T) {
	wireStatusClassifiers(t)
	pods := schema.GroupResource{Resource: "pods"}
	tunnel := &url.Error{Op: "Get", URL: "https://r-1.vorp-agent.svc:443/api/v1/pods", Err: errors.New("dial remote cluster through tunnel: dial timeout")}
	for _, tt := range []struct {
		name    string
		err     error
		cluster string
		want    codes.Code
	}{
		{"nil", nil, statusDirectCluster, codes.OK},
		{"existing status keeps its code", status.Error(codes.FailedPrecondition, "cluster not ready"), statusDirectCluster, codes.FailedPrecondition},
		{"wrapped existing status", fmt.Errorf("list: %w", status.Error(codes.ResourceExhausted, "limit")), statusDirectCluster, codes.ResourceExhausted},
		{"canceled", fmt.Errorf("list: %w", context.Canceled), statusDirectCluster, codes.Canceled},
		{"deadline", context.DeadlineExceeded, statusDirectCluster, codes.DeadlineExceeded},
		{"forbidden", apierrors.NewForbidden(pods, "p", errors.New("denied")), statusDirectCluster, codes.PermissionDenied},
		{"unauthorized on a direct cluster", apierrors.NewUnauthorized("expired"), statusDirectCluster, codes.FailedPrecondition},
		{"unauthorized on an agent cluster", apierrors.NewUnauthorized("rotated"), statusAgentCluster, codes.Unavailable},
		{"not found", apierrors.NewNotFound(pods, "p"), statusDirectCluster, codes.NotFound},
		{"conflict", apierrors.NewConflict(pods, "p", errors.New("stale")), statusDirectCluster, codes.Aborted},
		{"already exists", apierrors.NewAlreadyExists(pods, "p"), statusDirectCluster, codes.AlreadyExists},
		{"bad request", apierrors.NewBadRequest("bad selector"), statusDirectCluster, codes.InvalidArgument},
		{"service unavailable", apierrors.NewServiceUnavailable("busy"), statusDirectCluster, codes.Unavailable},
		{"too many requests", apierrors.NewTooManyRequests("slow down", 1), statusDirectCluster, codes.Unavailable},
		{"tunnel transport", tunnel, statusAgentCluster, codes.Unavailable},
		{"wrapped transport", fmt.Errorf("failed to list: %w", tunnel), statusAgentCluster, codes.Unavailable},
		{"credential revoked", fmt.Errorf("resolve: %w", registry.ErrAccessCredentialRevoked), statusAgentCluster, codes.PermissionDenied},
		{"credential deleted", registry.ErrAccessCredentialDeleted, statusAgentCluster, codes.PermissionDenied},
		{"credential unavailable", registry.ErrAccessCredentialUnavailable, statusAgentCluster, codes.Unavailable},
		{"credential cache full", registry.ErrAccessCredentialCacheCapacity, statusAgentCluster, codes.ResourceExhausted},
		{"credential cache closed", registry.ErrAccessCredentialCacheClosed, statusAgentCluster, codes.Unavailable},
		{"tunnel connection limit", remotecluster.ErrTunnelConnectionLimit, statusAgentCluster, codes.ResourceExhausted},
		{"tunnel credential invalidated", remotecluster.ErrTunnelCredentialInvalidated, statusAgentCluster, codes.Unavailable},
		{"tunnel dialer unavailable", remotecluster.ErrTunnelDialerUnavailable, statusAgentCluster, codes.Unavailable},
		{"tunnel gateway unreachable", fmt.Errorf("%w: create remote cluster tunnel: %w", remotecluster.ErrTunnelGatewayUnreachable, errors.New("connection refused")), statusAgentCluster, codes.Unavailable},
		{"tunnel gateway silent past the connect timeout", fmt.Errorf("%w: create remote cluster tunnel: %w", remotecluster.ErrTunnelGatewayUnreachable, context.DeadlineExceeded), statusAgentCluster, codes.Unavailable},
		{"credential version rejected", fmt.Errorf("%w: %w", registry.ErrAccessCredentialUnavailable, registry.ErrAccessCredentialRejected), statusAgentCluster, codes.Unavailable},
		{"cluster context missing", kubernetes.ErrClusterContextNotFound, statusDirectCluster, codes.NotFound},
		// Resource-type resolution. The wrapped cause keeps its code; only
		// an unrecognized one (client-go's discovery aggregate) is Unavailable.
		{"type not served", fmt.Errorf("list: %w", fmt.Errorf("%w: %q", kubernetes.ErrResourceTypeNotFound, "widgets")), statusAgentCluster, codes.NotFound},
		{"discovery failed, cause unrecognized", fmt.Errorf("%w: %w", kubernetes.ErrDiscoveryUnavailable, errors.New("aggregate: request canceled while waiting for connection")), statusAgentCluster, codes.Unavailable},
		{"discovery failed on a direct 401", fmt.Errorf("%w: %w", kubernetes.ErrDiscoveryUnavailable, apierrors.NewUnauthorized("expired")), statusDirectCluster, codes.FailedPrecondition},
		{"discovery failed on a revoked credential", fmt.Errorf("%w: %w", kubernetes.ErrDiscoveryUnavailable, registry.ErrAccessCredentialRevoked), statusAgentCluster, codes.PermissionDenied},
		{"discovery wait cancelled by the caller", fmt.Errorf("%w: %w", kubernetes.ErrDiscoveryUnavailable, context.Canceled), statusAgentCluster, codes.Canceled},
		{"discovery wait timed out", fmt.Errorf("%w: %w", kubernetes.ErrDiscoveryUnavailable, context.DeadlineExceeded), statusAgentCluster, codes.DeadlineExceeded},
		{"unknown cluster behind discovery", fmt.Errorf("%w: %w", kubernetes.ErrDiscoveryUnavailable, kubernetes.ErrClusterContextNotFound), statusDirectCluster, codes.NotFound},
		{"registry denial behind the credential sentinel", errors.Join(registry.ErrAccessCredentialUnavailable, fmt.Errorf("read: %w", status.Error(codes.PermissionDenied, "denied"))), statusAgentCluster, codes.Unavailable},
		{"registry rejection behind the credential sentinel", errors.Join(registry.ErrAccessCredentialUnavailable, fmt.Errorf("read: %w", status.Error(codes.Unauthenticated, "rejected"))), statusAgentCluster, codes.Unavailable},
		{"nested Unauthenticated on an agent cluster", fmt.Errorf("dial: %w", status.Error(codes.Unauthenticated, "rejected")), statusAgentCluster, codes.Unavailable},
		{"nested Unauthenticated on a direct cluster", fmt.Errorf("dial: %w", status.Error(codes.Unauthenticated, "rejected")), statusDirectCluster, codes.FailedPrecondition},
		{"unrecognized", errors.New("boom"), statusDirectCluster, codes.Internal},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := k8sstatus.Code(tt.err, tt.cluster, codes.Internal); got != tt.want {
				t.Fatalf("Code() = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestStatusKnown_TunnelCredentialInvalidated(t *testing.T) {
	wireStatusClassifiers(t)
	if code, ok := k8sstatus.Known(fmt.Errorf("patch: %w", remotecluster.ErrTunnelCredentialInvalidated), statusAgentCluster); !ok || code != codes.Unavailable {
		t.Fatalf("Known(invalidated credential) = %s %v, want Unavailable", code, ok)
	}
}

// rejectingCredentialSource answers every registry call with one status, as a
// hub that rejects the gateway's own identity does.
type rejectingCredentialSource struct{ err error }

func (s rejectingCredentialSource) GetAccessCredential(context.Context, string) (*controlv1.GetAccessCredentialResponse, error) {
	return nil, s.err
}

func (s rejectingCredentialSource) WatchAccessCredential(context.Context, *controlv1.WatchAccessCredentialRequest) (registry.AccessCredentialStream, error) {
	return nil, s.err
}

// TestStatus_RegistryStatusBehindAccessCredentialIsUnavailableAndHidden drives
// a real AccessCredentialCache: the registry's code must neither decide the
// client's code (Unavailable) nor stay visible to status.FromError, which the
// gRPC server applies to an error a handler returns without mapping it.
func TestStatus_RegistryStatusBehindAccessCredentialIsUnavailableAndHidden(t *testing.T) {
	wireStatusClassifiers(t)
	for _, registryCode := range []codes.Code{codes.Unauthenticated, codes.PermissionDenied, codes.Aborted, codes.FailedPrecondition} {
		t.Run(registryCode.String(), func(t *testing.T) {
			source := rejectingCredentialSource{err: status.Error(registryCode, "registry rejected the call")}
			cache, err := registry.NewAccessCredentialCache(context.Background(), source, 1, time.Hour, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(cache.Close)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			_, err = cache.Resolve(ctx, statusAgentCluster)
			if !errors.Is(err, registry.ErrAccessCredentialUnavailable) {
				t.Fatalf("Resolve() error = %v, want ErrAccessCredentialUnavailable", err)
			}
			if got := k8sstatus.Code(err, statusAgentCluster, codes.Internal); got != codes.Unavailable {
				t.Fatalf("Code() = %s, want Unavailable", got)
			}
			if got := status.Code(err); got != codes.Unknown {
				t.Fatalf("status.Code() = %s, want the registry status hidden (Unknown)", got)
			}
		})
	}
}
