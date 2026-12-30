// auth_test.go covers exact TokenReview workload identity and audience checks.
package pfauthority

import (
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type fakeTokenReviewer struct {
	response *authenticationv1.TokenReview
	err      error
	request  *authenticationv1.TokenReview
}

func (f *fakeTokenReviewer) Create(_ context.Context, request *authenticationv1.TokenReview, _ metav1.CreateOptions) (*authenticationv1.TokenReview, error) {
	f.request = request
	return f.response, f.err
}

func authContext(value string) context.Context {
	return metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", value))
}

func TestWorkloadAuthenticator_ExactIdentityAndAudience(t *testing.T) {
	tests := []struct {
		name      string
		header    string
		response  *authenticationv1.TokenReview
		reviewErr error
		wantCode  codes.Code
	}{
		{name: "valid", header: "Bearer signed", response: &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{Authenticated: true, User: authenticationv1.UserInfo{Username: "system:serviceaccount:vorp:pf"}, Audiences: []string{"other", "authority"}}}, wantCode: codes.OK},
		{name: "wrong namespace", header: "Bearer signed", response: &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{Authenticated: true, User: authenticationv1.UserInfo{Username: "system:serviceaccount:other:pf"}, Audiences: []string{"authority"}}}, wantCode: codes.PermissionDenied},
		{name: "wrong service account", header: "Bearer signed", response: &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{Authenticated: true, User: authenticationv1.UserInfo{Username: "system:serviceaccount:vorp:other"}, Audiences: []string{"authority"}}}, wantCode: codes.PermissionDenied},
		{name: "wrong audience", header: "Bearer signed", response: &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{Authenticated: true, User: authenticationv1.UserInfo{Username: "system:serviceaccount:vorp:pf"}, Audiences: []string{"other"}}}, wantCode: codes.Unauthenticated},
		{name: "empty returned audience", header: "Bearer signed", response: &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{Authenticated: true, User: authenticationv1.UserInfo{Username: "system:serviceaccount:vorp:pf"}}}, wantCode: codes.Unauthenticated},
		{name: "unauthenticated", header: "Bearer forged", response: &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{Authenticated: false}}, wantCode: codes.Unauthenticated},
		{name: "api error", header: "Bearer signed", reviewErr: errors.New("api unavailable"), wantCode: codes.Unauthenticated},
		{name: "missing bearer", header: "Basic value", wantCode: codes.Unauthenticated},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reviewer := &fakeTokenReviewer{response: test.response, err: test.reviewErr}
			auth := NewWorkloadAuthenticator(reviewer, "vorp", "pf", "authority", time.Second)
			err := auth.authenticate(authContext(test.header))
			if got := status.Code(err); got != test.wantCode {
				t.Fatalf("code = %v, want %v (err=%v)", got, test.wantCode, err)
			}
			if test.wantCode == codes.OK {
				if reviewer.request == nil || reviewer.request.Spec.Token != "signed" {
					t.Fatalf("TokenReview token = %#v", reviewer.request)
				}
				if len(reviewer.request.Spec.Audiences) != 1 || reviewer.request.Spec.Audiences[0] != "authority" {
					t.Fatalf("TokenReview audiences = %v", reviewer.request.Spec.Audiences)
				}
			}
		})
	}
}
