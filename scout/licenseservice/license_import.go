// license_import.go implements LicenseService.ImportLicense: installing an
// air-gapped license file — the .lic issued for this hub's
// HWID — from the UI instead of putting it into the scout-license Secret by hand.
//
// Everything that decides whether the file is usable is checked BEFORE anything is
// written: the signature, that it is an air-gapped server license, that it was issued for
// this hub's HWID, and that it is not over. One that ended less than 14 days ago is taken, as
// an online key is on its own hub: the HWID keeps it from any other. A file
// that fails here never reaches the Secret, so a wrong upload cannot replace a working
// license. The write itself is the
// one Activate does (installCertificate); the manager re-checks the HWID on every load
// (licensing/hwid.go).
package licenseservice

import (
	"context"
	"fmt"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/licensing"
)

// maxLicenseFileBytes caps an upload. A signed license is about a kilobyte; anything far
// larger is not one, and refusing it early keeps a stray upload out of the parser.
const maxLicenseFileBytes = 64 << 10

// ImportLicense verifies an air-gapped license file and stores it in the scout-license
// Secret. See the package doc above for the order of checks.
func (s *LicenseService) ImportLicense(ctx context.Context, req *sescoutv1.ImportLicenseRequest) (*sescoutv1.ImportLicenseResponse, error) {
	if s.k8sStorage == nil || s.storage == nil {
		return nil, status.Error(codes.Unimplemented, "license files are installed on VorPilot Server only")
	}
	if err := s.requireAdmin(ctx, "install a license"); err != nil {
		return nil, err
	}
	pemBytes := req.GetLicenseFile()
	if len(pemBytes) == 0 || len(pemBytes) > maxLicenseFileBytes {
		return nil, status.Error(codes.InvalidArgument, "this is not a VorPilot license file")
	}

	data, err := s.manager.VerifyCertificate(pemBytes)
	if err != nil {
		s.logWarn("import license: file does not verify: %v", err)
		return nil, status.Error(codes.InvalidArgument, "this is not a valid VorPilot license file")
	}
	if err := s.checkImportable(ctx, data); err != nil {
		return nil, err
	}

	if err := s.installCertificate(ctx, pemBytes); err != nil {
		s.logError("import license: " + err.Error())
		return nil, status.Error(codes.Internal, "failed to save the license")
	}
	s.logInfo("license file imported (plan=%s, hwid=%s, expiry=%s)", data.Plan, data.HWID, data.Expiry.Format(time.RFC3339))
	return &sescoutv1.ImportLicenseResponse{Success: true, Status: s.buildStatus()}, nil
}

// checkImportable rejects a verified certificate this hub cannot use, with wording the
// UI shows as is.
func (s *LicenseService) checkImportable(ctx context.Context, data *licensing.LicenseData) error {
	if data.TTL != 0 {
		return status.Error(codes.FailedPrecondition, "this license is activated online: enter its key instead")
	}
	if !licensing.IsPlanCompatibleWithMode(data.Plan, licensing.ModeStandalone) {
		return status.Error(codes.FailedPrecondition, notForServer)
	}
	if licensing.Over(data, time.Now()) {
		return status.Error(codes.FailedPrecondition, "this license ended more than 14 days ago")
	}
	ids, err := s.manager.LocalHWIDs(ctx)
	if err != nil {
		s.logWarn("import license: cluster HWID unavailable: %v", err)
		return status.Error(codes.Unavailable, "the cluster's hardware ID could not be read; make sure VorPilot can read the kube-system namespace")
	}
	if !licensing.HWIDMatches(data.HWID, ids) {
		return status.Error(codes.FailedPrecondition,
			fmt.Sprintf("this license was issued for another hub (%s); this hub's HWID is %s", hwidOrNone(data.HWID), ids[0]))
	}
	return nil
}

func hwidOrNone(h string) string {
	if h == "" {
		return "no HWID"
	}
	return h
}
