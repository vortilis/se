// license_failures_test.go covers changes of the license that fail half-way: a
// key the hub works on keeps its hub when storing it again fails, one that is not for a hub never
// replaces the license held, a license that stays in the Secret is not reported removed, and a
// removal does not take the license another administrator installed meanwhile.
package licenseservice

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"vortilis.com/vorpilot/internal/enterprise/fingerprint"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/licensing"
)

func secretsFailing(verb string) *fake.Clientset {
	client := fake.NewSimpleClientset()
	client.PrependReactor(verb, "secrets", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
		return true, nil, errors.New("etcdserver: request timed out")
	})
	return client
}

func TestActivate_AFailedWriteFreesOnlyAKeyTheHubDoesNotWorkOn(t *testing.T) {
	held := onlineLicense()
	for key, freed := range map[string]int{held.LicenseKey: 0, "another-key": 1} {
		provider := &mockLicenseProvider{pem: certificate, parseResult: onlineLicense()}
		mgr := newTestLicenseManager(t, licensing.StateActive, held)
		svc, _ := newService(t, mgr, provider, licensing.NewK8sSecretStorage(secretsFailing("create"), "vorp", nil))
		if _, err := svc.Activate(adminCtx(), &sescoutv1.ActivateRequest{LicenseKey: key}); status.Code(err) != codes.Internal {
			t.Errorf("%s: %v, want Internal", key, err)
		}
		if len(provider.deactivated) != freed || mgr.State() != licensing.StateActive {
			t.Errorf("%s: freed %v, state %s", key, provider.deactivated, mgr.State())
		}
	}
}

func TestActivate_AKeyThatIsNotForAHubReplacesNothing(t *testing.T) {
	other := onlineLicense()
	other.Plan = "another" // a plan this hub does not take
	mgr := newTestLicenseManager(t, licensing.StateActive, onlineLicense())
	client := fake.NewSimpleClientset()
	svc, _ := newService(t, mgr, &mockLicenseProvider{pem: certificate, parseResult: other}, licensing.NewK8sSecretStorage(client, "vorp", nil))
	resp, err := svc.Activate(adminCtx(), &sescoutv1.ActivateRequest{LicenseKey: "another-key"})
	if err != nil || resp.GetSuccess() || resp.GetErrorMessage() != notForServer {
		t.Errorf("Activate = %+v, %v; want %q", resp, err, notForServer)
	}
	if mgr.State() != licensing.StateActive || storedLicense(t, client) != "" {
		t.Errorf("state %s, stored %q", mgr.State(), storedLicense(t, client))
	}
}

func TestDeactivate_ALicenseThatStaysInTheSecretIsNotReportedRemoved(t *testing.T) {
	mgr := newTestLicenseManager(t, licensing.StateActive, onlineLicense())
	svc, _ := newService(t, mgr, &mockLicenseProvider{}, licensing.NewK8sSecretStorage(secretsFailing("delete"), "vorp", nil))
	if resp, err := svc.Deactivate(adminCtx(), &sescoutv1.DeactivateRequest{}); status.Code(err) != codes.Internal {
		t.Errorf("Deactivate = %+v, %v; want Internal", resp, err)
	}
	if mgr.State() != licensing.StateActive {
		t.Errorf("state = %s: the page would show no license to remove again", mgr.State())
	}
}

// Nothing about an air-gapped license leaves the hub, and removing it needs no network.
func TestDeactivate_AnAirgappedLicenseIsRemovedWithoutThePlatform(t *testing.T) {
	license := onlineLicense()
	license.TTL = 0
	mgr := newTestLicenseManager(t, licensing.StateActive, license)
	provider := &mockLicenseProvider{deactivateErr: errors.New("no route to host")}
	store := licensing.NewK8sSecretStorage(fake.NewSimpleClientset(), "vorp", nil)
	if err := store.Save(context.Background(), certificate, nil); err != nil {
		t.Fatal(err)
	}
	svc, _ := newService(t, mgr, provider, store)
	if resp, err := svc.Deactivate(adminCtx(), &sescoutv1.DeactivateRequest{}); err != nil || !resp.GetSuccess() {
		t.Fatalf("Deactivate = %+v, %v", resp, err)
	}
	if len(provider.deactivated) != 0 || mgr.State() != licensing.StateNoLicense {
		t.Errorf("asked the platform about %v, state %s", provider.deactivated, mgr.State())
	}
}

// The other replicas read the license from the Secret alone, whatever path the
// file store keeps its salt at.
func TestStoreLicenseInSecret_TakesTheSaltAlong(t *testing.T) {
	store := licensing.NewK8sSecretStorage(fake.NewSimpleClientset(), "vorp", nil)
	svc, _ := newService(t, newTestLicenseManager(t, licensing.StateNoLicense, nil), &mockLicenseProvider{}, store)
	dir := t.TempDir()
	svc.storage = licensing.NewFileStorage(filepath.Join(dir, "license.polar"), licensing.EncryptionConfig{
		Enabled: true, SaltFilePath: filepath.Join(dir, "elsewhere", "salt"),
	}, nil)
	if err := svc.storeLicenseInSecret(context.Background(), certificate); err != nil {
		t.Fatal(err)
	}
	stored, err := store.GetSecretData(context.Background())
	if err != nil || len(stored["storage.key"]) == 0 || bytes.Equal(stored["license"], certificate) {
		t.Fatalf("stored %d bytes of license, %d of salt (%v); want both, encrypted", len(stored["license"]), len(stored["storage.key"]), err)
	}
}

func TestDeactivate_LeavesTheLicenseInstalledMeanwhile(t *testing.T) {
	ctx := context.Background()
	store := licensing.NewK8sSecretStorage(fake.NewSimpleClientset(), "vorp", nil)
	mgr := newTestLicenseManager(t, licensing.StateActive, onlineLicense())
	provider := &removingProvider{during: func() {
		next := onlineLicense()
		next.LicenseKey = "next-key"
		_ = store.Save(ctx, []byte("next"), nil)
		mgr.ForceState(next, licensing.StateActive)
	}}
	svc, _ := newService(t, mgr, nil, store)
	svc.provider = provider
	if _, err := svc.Deactivate(adminCtx(), &sescoutv1.DeactivateRequest{}); err != nil {
		t.Fatal(err)
	}
	stored, err := store.GetSecretData(ctx)
	if err != nil || string(stored["license"]) != "next" || mgr.Data() == nil || mgr.Data().LicenseKey != "next-key" {
		t.Errorf("stored %q (%v), held %+v; want the license installed meanwhile", stored["license"], err, mgr.Data())
	}
}

// removingProvider runs during while the platform frees a key.
type removingProvider struct {
	mockLicenseProvider
	during func()
}

func (p *removingProvider) Deactivate(context.Context, string, fingerprint.Vector, *fingerprint.Vector) error {
	p.during()
	return nil
}
