// license_import_test.go covers LicenseService.ImportLicense: who may call it,
// which files it refuses BEFORE writing anything, and that an accepted file lands in the
// scout-license Secret.
package licenseservice

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"vortilis.com/vorpilot/internal/enterprise/fingerprint"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/licensing"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
)

// clusterFP reports a standalone cluster identity (one kube-system UID signal), whose
// DisplayID is the HWID-xxxx-… form an air-gapped license carries.
type clusterFP struct{ v fingerprint.Vector }

func (c *clusterFP) Get(context.Context) (string, error)                   { return c.v.DisplayID(), nil }
func (c *clusterFP) GetVector(context.Context) (fingerprint.Vector, error) { return c.v, nil }
func (c *clusterFP) GetVectorPrev(context.Context) (*fingerprint.Vector, error) {
	return nil, nil
}

// cannedParser returns a fixed parse result — the signature check is the licensing
// package's concern; here the parsed fields decide.
type cannedParser struct {
	data *licensing.LicenseData
	err  error
}

func (p *cannedParser) Parse([]byte) (*licensing.LicenseData, error) { return p.data, p.err }

var importCluster = fingerprint.Vector{
	Version: fingerprint.FPVersion,
	Signals: map[string]string{fingerprint.SigClusterUID: "1111aaaabbbbccccddddeeeeffff"},
}

func airgappedFor(hwid string) *licensing.LicenseData {
	return &licensing.LicenseData{
		Plan:     licensing.PlanServerPro,
		Provider: licensing.ProviderPlatform,
		Created:  time.Now().Add(-time.Hour),
		Expiry:   time.Now().Add(365 * 24 * time.Hour),
		HWID:     hwid,
		TTL:      0,
	}
}

type importRig struct {
	svc    *LicenseService
	client *fake.Clientset
}

func newImportRig(t *testing.T, parsed *licensing.LicenseData, parseErr error) importRig {
	t.Helper()
	mgr := licensing.NewLicenseManager("/nonexistent", licensing.ModeStandalone, licensing.EncryptionConfig{}, nil)
	mgr.SetProvider(&cannedParser{data: parsed, err: parseErr})
	mgr.SetFingerprintProvider(&clusterFP{v: importCluster})
	client := fake.NewSimpleClientset()
	storage := licensing.NewFileStorage(filepath.Join(t.TempDir(), "license.polar"), licensing.EncryptionConfig{}, nil)
	svc := NewLicenseService(mgr, nil, storage, &clusterFP{v: importCluster},
		licensing.NewK8sSecretStorage(client, "vorp", nil), nil)
	svc.SetAdminConfig(oidcconfig.ForAdminGroups("admins"))
	return importRig{svc: svc, client: client}
}

var licenseFile = []byte("-----BEGIN LICENSE FILE-----\nx\n-----END LICENSE FILE-----\n")

func (r importRig) secretExists(t *testing.T) bool {
	t.Helper()
	_, err := r.client.CoreV1().Secrets("vorp").Get(context.Background(), "scout-license", metav1.GetOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		t.Fatalf("get secret: %v", err)
	}
	return err == nil
}

func TestImportLicense_StoresAFileForThisCluster(t *testing.T) {
	rig := newImportRig(t, airgappedFor(importCluster.DisplayID()), nil)
	resp, err := rig.svc.ImportLicense(adminCtx(), &sescoutv1.ImportLicenseRequest{LicenseFile: licenseFile})
	if err != nil {
		t.Fatalf("ImportLicense: %v", err)
	}
	if !resp.GetSuccess() || resp.GetStatus().GetState() != string(licensing.StateActive) {
		t.Fatalf("response = %+v, want success with the license in force", resp)
	}
	secret, err := rig.client.CoreV1().Secrets("vorp").Get(context.Background(), "scout-license", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("scout-license Secret not written: %v", err)
	}
	if string(secret.Data["license"]) != string(licenseFile) {
		t.Errorf("Secret holds %q, want the uploaded file", secret.Data["license"])
	}
}

// The 14 days after the end are for the hub that had the license, which may have lost it.
func TestImportLicense_TakesAFileThatEndedDaysAgo(t *testing.T) {
	ended := airgappedFor(importCluster.DisplayID())
	ended.Expiry = time.Now().Add(-13 * 24 * time.Hour)
	rig := newImportRig(t, ended, nil)
	resp, err := rig.svc.ImportLicense(adminCtx(), &sescoutv1.ImportLicenseRequest{LicenseFile: licenseFile})
	if err != nil {
		t.Fatalf("ImportLicense: %v", err)
	}
	if resp.GetStatus().GetState() != string(licensing.StateExpired) || !rig.secretExists(t) {
		t.Fatalf("status = %+v, want the license stored and in its last days", resp.GetStatus())
	}
}

func TestImportLicense_Refusals(t *testing.T) {
	expired := airgappedFor(importCluster.DisplayID())
	expired.Expiry = time.Now().Add(-15 * 24 * time.Hour)
	online := airgappedFor(importCluster.DisplayID())
	online.TTL = 86400
	otherPlan := airgappedFor(importCluster.DisplayID())
	otherPlan.Plan = licensing.Plan("another") // a plan this hub does not take

	cases := []struct {
		name     string
		parsed   *licensing.LicenseData
		parseErr error
		ctx      context.Context
		file     []byte
		want     codes.Code
	}{
		{"not an admin", airgappedFor(importCluster.DisplayID()), nil, userCtx(), licenseFile, codes.PermissionDenied},
		{"no identity at all", airgappedFor(importCluster.DisplayID()), nil, context.Background(), licenseFile, codes.PermissionDenied},
		{"empty upload", airgappedFor(importCluster.DisplayID()), nil, adminCtx(), nil, codes.InvalidArgument},
		{"oversized upload", airgappedFor(importCluster.DisplayID()), nil, adminCtx(), make([]byte, maxLicenseFileBytes+1), codes.InvalidArgument},
		{"does not verify", nil, errors.New("bad signature"), adminCtx(), licenseFile, codes.InvalidArgument},
		{"online license", online, nil, adminCtx(), licenseFile, codes.FailedPrecondition},
		{"not a server plan", otherPlan, nil, adminCtx(), licenseFile, codes.FailedPrecondition},
		{"over for 15 days", expired, nil, adminCtx(), licenseFile, codes.FailedPrecondition},
		{"another cluster", airgappedFor("HWID-1111-2222-3333-4444-5555-6666"), nil, adminCtx(), licenseFile, codes.FailedPrecondition},
		{"no HWID", airgappedFor(""), nil, adminCtx(), licenseFile, codes.FailedPrecondition},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rig := newImportRig(t, tc.parsed, tc.parseErr)
			_, err := rig.svc.ImportLicense(tc.ctx, &sescoutv1.ImportLicenseRequest{LicenseFile: tc.file})
			if got := status.Code(err); got != tc.want {
				t.Fatalf("code = %v (%v), want %v", got, err, tc.want)
			}
			if rig.secretExists(t) {
				t.Error("a refused file must not be written to the Secret")
			}
		})
	}
}

func TestImportLicense_AnotherClusterNamesBothHWIDs(t *testing.T) {
	rig := newImportRig(t, airgappedFor("HWID-1111-2222-3333-4444-5555-6666"), nil)
	_, err := rig.svc.ImportLicense(adminCtx(), &sescoutv1.ImportLicenseRequest{LicenseFile: licenseFile})
	msg := status.Convert(err).Message()
	for _, want := range []string{"HWID-1111-2222-3333-4444-5555-6666", importCluster.DisplayID()} {
		if !strings.Contains(msg, want) {
			t.Errorf("message %q does not name %s", msg, want)
		}
	}
}

func TestImportLicense_NotOnDesktopOrWithoutOIDC(t *testing.T) {
	rig := newImportRig(t, airgappedFor(importCluster.DisplayID()), nil)
	rig.svc.SetAdminConfig(nil)
	if _, err := rig.svc.ImportLicense(adminCtx(), &sescoutv1.ImportLicenseRequest{LicenseFile: licenseFile}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("without OIDC config: %v, want PermissionDenied", err)
	}

	desktop := NewLicenseService(nil, nil, nil, nil, nil, nil)
	if _, err := desktop.ImportLicense(adminCtx(), &sescoutv1.ImportLicenseRequest{LicenseFile: licenseFile}); status.Code(err) != codes.Unimplemented {
		t.Errorf("desktop: %v, want Unimplemented", err)
	}
}
