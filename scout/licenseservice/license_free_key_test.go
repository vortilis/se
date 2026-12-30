// license_free_key_test.go covers RequestFreeKey: the key is installed like
// an entered one, a license in force is not replaced but one past its end is, and a failure
// tells the administrator whether the platform refused or did not answer.
package licenseservice

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/licensing"
)

// storedLicense returns what the scout-license Secret holds, "" without one.
func storedLicense(t *testing.T, client *fake.Clientset) string {
	t.Helper()
	secret, err := client.CoreV1().Secrets("vorp").Get(context.Background(), "scout-license", metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(secret.Data["license"])
}

func freeLicense() *licensing.LicenseData {
	data := onlineLicense()
	data.Plan, data.LicenseKey = licensing.PlanServerBeta, "vorp1.free.abc123xyz"
	return data
}

func askFreeKey(svc *LicenseService) (*sescoutv1.RequestFreeKeyResponse, error) {
	return svc.RequestFreeKey(adminCtx(), &sescoutv1.RequestFreeKeyRequest{TermsVersion: "3.0"})
}

// The key is for a hub without a license in force: never entered, refused, or past its end —
// the 14 days are there to move over without losing the seats in between.
func TestRequestFreeKey_InstallsTheKey(t *testing.T) {
	for name, state := range map[string]licensing.LicenseState{
		"no license":           licensing.StateNoLicense,
		"a refused license":    licensing.StateInvalid,
		"a license that ended": licensing.StateExpired,
	} {
		t.Run(name, func(t *testing.T) {
			var held *licensing.LicenseData
			if state != licensing.StateNoLicense {
				held = onlineLicense()
			}
			mgr := newTestLicenseManager(t, state, held)
			if state == licensing.StateInvalid {
				mgr.ForceStateWithMessage(held, state, "not activated")
			}
			client := fake.NewSimpleClientset()
			provider := &mockLicenseProvider{pem: certificate, parseResult: freeLicense()}
			svc, _ := newService(t, mgr, provider, licensing.NewK8sSecretStorage(client, "vorp", nil))

			resp, err := askFreeKey(svc)
			if err != nil {
				t.Fatalf("RequestFreeKey: %v", err)
			}
			st := resp.GetStatus()
			if st.GetState() != string(licensing.StateActive) || st.GetPlan() != string(licensing.PlanServerBeta) || st.GetStatusMessage() != "" {
				t.Errorf("status = %+v, want the free key in force", st)
			}
			if len(provider.freeKeyTerms) != 1 || provider.freeKeyTerms[0] != "3.0" {
				t.Errorf("the platform was asked with terms %v", provider.freeKeyTerms)
			}
			if storedLicense(t, client) != string(certificate) {
				t.Error("the key is not in the Secret: a restart would lose it")
			}
		})
	}
}

func TestRequestFreeKey_AskedOnlyWhenItMayBe(t *testing.T) {
	for name, tc := range map[string]struct {
		state licensing.LicenseState
		terms string
		want  codes.Code
	}{
		"a license in force":     {licensing.StateActive, "3.0", codes.AlreadyExists},
		"a license ending soon":  {licensing.StateExpiringSoon, "3.0", codes.AlreadyExists},
		"the terms not accepted": {licensing.StateNoLicense, "", codes.InvalidArgument},
		"a blank terms version":  {licensing.StateNoLicense, "  ", codes.InvalidArgument},
	} {
		t.Run(name, func(t *testing.T) {
			var held *licensing.LicenseData
			if tc.state != licensing.StateNoLicense {
				held = onlineLicense()
			}
			provider := &mockLicenseProvider{pem: certificate, parseResult: freeLicense()}
			svc, _ := newService(t, newTestLicenseManager(t, tc.state, held), provider, nil)

			_, err := svc.RequestFreeKey(adminCtx(), &sescoutv1.RequestFreeKeyRequest{TermsVersion: tc.terms})
			if status.Code(err) != tc.want {
				t.Errorf("code = %v (%v), want %v", status.Code(err), err, tc.want)
			}
			if len(provider.freeKeyTerms) != 0 {
				t.Error("the platform was asked")
			}
		})
	}
}

// The hub asks about the license it holds first: it may only have been out of contact, or renewed
// since its last day.
func TestRequestFreeKey_ALicenseThePlatformConfirmsStays(t *testing.T) {
	longAgo := time.Now().Add(-20 * 24 * time.Hour)
	for name, state := range map[string]licensing.LicenseState{"out of contact": licensing.StateInvalid, "past its last day": licensing.StateExpired} {
		t.Run(name, func(t *testing.T) {
			held := onlineLicense()
			held.IssuedAt = longAgo
			if state == licensing.StateExpired {
				held.IssuedAt, held.Expiry = time.Now(), time.Now().Add(-time.Hour)
			}
			mgr := newTestLicenseManager(t, state, held)
			client := fake.NewSimpleClientset()
			provider := &mockLicenseProvider{pem: certificate, parseResult: onlineLicense()} // what the platform confirms
			provider.validate = func() (licensing.PlatformResult, error) {
				return licensing.PlatformResult{PEM: certificate}, nil
			}
			svc, _ := newService(t, mgr, provider, licensing.NewK8sSecretStorage(client, "vorp", nil))

			if _, err := askFreeKey(svc); status.Code(err) != codes.AlreadyExists {
				t.Errorf("RequestFreeKey: %v, want AlreadyExists", err)
			}
			if len(provider.freeKeyTerms) != 0 || mgr.State() != licensing.StateActive || storedLicense(t, client) != string(certificate) {
				t.Errorf("asked for a free key %d times, state %s, stored %q; want the license confirmed and kept",
					len(provider.freeKeyTerms), mgr.State(), storedLicense(t, client))
			}
		})
	}
}

// Without an answer about the license held there would be none about the key: one time-out, not two.
func TestRequestFreeKey_NoAnswerAboutTheLicenseHeld(t *testing.T) {
	held := onlineLicense()
	provider := &mockLicenseProvider{pem: certificate, parseResult: freeLicense()}
	provider.validate = func() (licensing.PlatformResult, error) {
		return licensing.PlatformResult{}, sendFailed(errors.New("i/o timeout"))
	}
	svc, _ := newService(t, newTestLicenseManager(t, licensing.StateInvalid, held), provider, nil)
	if _, err := askFreeKey(svc); status.Code(err) != codes.Unavailable || !strings.Contains(err.Error(), "https://api") {
		t.Errorf("RequestFreeKey: %v, want Unavailable with what to check", err)
	}
	if len(provider.freeKeyTerms) != 0 {
		t.Error("a free key was asked for")
	}
}

// Another administrator may activate a license while the platform answers.
func TestRequestFreeKey_ALicenseActivatedMeanwhileStays(t *testing.T) {
	mgr := newTestLicenseManager(t, licensing.StateInvalid, onlineLicense())
	client := fake.NewSimpleClientset()
	provider := &mockLicenseProvider{pem: certificate, parseResult: freeLicense()}
	provider.onFreeKey = func() { mgr.ForceState(onlineLicense(), licensing.StateActive) }
	svc, _ := newService(t, mgr, provider, licensing.NewK8sSecretStorage(client, "vorp", nil))

	if _, err := askFreeKey(svc); status.Code(err) != codes.AlreadyExists {
		t.Errorf("RequestFreeKey: %v, want AlreadyExists", err)
	}
	if stored := storedLicense(t, client); stored != "" {
		t.Errorf("the free key replaced the license in the Secret: %q", stored)
	}
}

// A refusal is the platform's to explain, word for word. A 403 without its code is a proxy on
// the way: no answer, the same as no network.
func TestRequestFreeKey_Failures(t *testing.T) {
	const closed = "Free keys are no longer issued. Write to support@vortilis.com."
	for name, tc := range map[string]struct {
		err     error
		want    codes.Code
		message string
	}{
		"the platform refused": {&licensing.PermanentError{StatusCode: 403, Code: "free_keys_closed", Message: closed}, codes.FailedPrecondition, closed},
		"a proxy's own 403":    {&licensing.PermanentError{StatusCode: 403, Message: "license-platform API error (403): <html>"}, codes.Unavailable, ""},
		"no network":           {sendFailed(errors.New("dial tcp: no route to host")), codes.Unavailable, ""},
	} {
		t.Run(name, func(t *testing.T) {
			svc, _ := newService(t, newTestLicenseManager(t, licensing.StateNoLicense, nil), &mockLicenseProvider{freeKeyErr: tc.err}, nil)
			_, err := askFreeKey(svc)
			st := status.Convert(err)
			if st.Code() != tc.want || (tc.message != "" && st.Message() != tc.message) {
				t.Errorf("%v: %q, want %v %q", st.Code(), st.Message(), tc.want, tc.message)
			}
			if tc.want == codes.Unavailable && !strings.Contains(st.Message(), "https://api") {
				t.Errorf("%q does not say what to check", st.Message())
			}
		})
	}
}

// Without the cluster's identity a request would be another hub's every time.
func TestRequestFreeKey_NoIdentity(t *testing.T) {
	provider := &mockLicenseProvider{pem: certificate, parseResult: freeLicense()}
	svc, _ := newService(t, newTestLicenseManager(t, licensing.StateNoLicense, nil), provider, nil)
	svc.fpProvider = nil
	if _, err := askFreeKey(svc); status.Code(err) != codes.FailedPrecondition || len(provider.freeKeyTerms) != 0 {
		t.Errorf("RequestFreeKey: %v, asked %v", err, provider.freeKeyTerms)
	}
}
