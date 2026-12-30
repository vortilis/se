// auth.go authenticates the dedicated PF workload with Kubernetes TokenReview
// and an exact namespace, ServiceAccount, and projected-token audience.
package pfauthority

import (
	"context"
	"fmt"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// TokenReviewer is satisfied by clientset.AuthenticationV1().TokenReviews().
type TokenReviewer interface {
	Create(context.Context, *authenticationv1.TokenReview, metav1.CreateOptions) (*authenticationv1.TokenReview, error)
}

// WorkloadAuthenticator validates projected ServiceAccount tokens fail-closed.
type WorkloadAuthenticator struct {
	reviewer      TokenReviewer
	expectedUser  string
	audience      string
	reviewTimeout time.Duration
}

// NewWorkloadAuthenticator constructs an exact-match TokenReview authenticator.
func NewWorkloadAuthenticator(reviewer TokenReviewer, namespace, serviceAccount, audience string, timeout time.Duration) *WorkloadAuthenticator {
	return &WorkloadAuthenticator{
		reviewer:      reviewer,
		expectedUser:  fmt.Sprintf("system:serviceaccount:%s:%s", namespace, serviceAccount),
		audience:      audience,
		reviewTimeout: timeout,
	}
}

func bearerToken(ctx context.Context) (string, error) {
	values := metadata.ValueFromIncomingContext(ctx, "authorization")
	if len(values) != 1 {
		return "", status.Error(codes.Unauthenticated, "workload bearer token is required")
	}
	parts := strings.Fields(values[0])
	if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") || parts[1] == "" {
		return "", status.Error(codes.Unauthenticated, "workload bearer token is invalid")
	}
	return parts[1], nil
}

func (a *WorkloadAuthenticator) authenticate(ctx context.Context) error {
	if a == nil || a.reviewer == nil || a.audience == "" || a.expectedUser == "" || a.reviewTimeout <= 0 {
		return status.Error(codes.Unauthenticated, "workload authentication is unavailable")
	}
	token, err := bearerToken(ctx)
	if err != nil {
		return err
	}
	reviewCtx, cancel := context.WithTimeout(ctx, a.reviewTimeout)
	defer cancel()
	review, err := a.reviewer.Create(reviewCtx, &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{Token: token, Audiences: []string{a.audience}},
	}, metav1.CreateOptions{})
	if err != nil || review == nil || !review.Status.Authenticated {
		return status.Error(codes.Unauthenticated, "workload token review failed")
	}
	if review.Status.User.Username != a.expectedUser {
		return status.Error(codes.PermissionDenied, "workload identity is not allowed")
	}
	for _, returned := range review.Status.Audiences {
		if returned == a.audience {
			return nil
		}
	}
	return status.Error(codes.Unauthenticated, "workload token audience is invalid")
}

// UnaryInterceptor authenticates private unary authority RPCs.
func (a *WorkloadAuthenticator) UnaryInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if err := a.authenticate(ctx); err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

// StreamInterceptor authenticates a policy feed before its handler runs.
func (a *WorkloadAuthenticator) StreamInterceptor() grpc.StreamServerInterceptor {
	return func(srv any, stream grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if err := a.authenticate(stream.Context()); err != nil {
			return err
		}
		return handler(srv, stream)
	}
}
