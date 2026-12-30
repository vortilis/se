// license_free_key.go implements LicenseService.RequestFreeKey: the button
// that gets this hub's free key — 99 users until the date the platform sets — without an
// account or an email. The platform issues one key per hub and answers a repeated request with
// the same one, so nothing is lost when the hub cannot store it: asking again is enough.
//
// The request leaves the hub only here, when an administrator asks. It carries the hub's ID and
// version and the version of the accepted terms, nothing else. A hub that holds a license which is
// not in force asks about that one first (confirmHeld).
package licenseservice

import (
	"context"
	"errors"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"vortilis.com/vorpilot/internal/enterprise/fingerprint"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/licensing"
)

var errLicenseInForce = status.Error(codes.AlreadyExists, "this hub already has a license in force")

// keepsLicense reports a license a free key must not replace.
func (s *LicenseService) keepsLicense() bool {
	state := s.manager.State()
	return state.InForce() && state != licensing.StateExpired
}

// RequestFreeKey gets the hub's free key and installs it.
func (s *LicenseService) RequestFreeKey(ctx context.Context, req *sescoutv1.RequestFreeKeyRequest) (*sescoutv1.RequestFreeKeyResponse, error) {
	if err := s.requireAdmin(ctx, "get a free key"); err != nil {
		return nil, err
	}
	if s.provider == nil || s.storage == nil {
		return nil, status.Error(codes.Unimplemented, "online licensing not configured")
	}
	termsVersion := strings.TrimSpace(req.GetTermsVersion())
	if termsVersion == "" {
		return nil, status.Error(codes.InvalidArgument, "terms_version is required")
	}
	// A free key must not replace a license that is in force. The days after its end are the
	// time to move to the free key without losing the seats in between.
	if s.keepsLicense() {
		return nil, errLicenseInForce
	}

	fp, fpPrev, err := s.requireIdentity(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.confirmHeld(ctx, fp, fpPrev); err != nil {
		return nil, err
	}
	result, err := s.provider.FreeKey(ctx, fp, termsVersion)
	if err != nil {
		s.logWarn("free key request failed (hwid=%s...): %v", truncateFP(fp.DisplayID()), err)
		return nil, freeKeyError(err)
	}
	if refusal := s.acceptCertificate(result); refusal != "" {
		return nil, status.Error(codes.Unavailable, refusal)
	}
	// Another administrator may have activated a license while the platform answered.
	unlock := s.manager.LockInstall()
	defer unlock()
	if s.keepsLicense() {
		return nil, errLicenseInForce
	}
	if err := s.installLocked(ctx, result.PEM); err != nil {
		s.logWarn("store the free key: %v", err)
		return nil, status.Error(codes.Internal, "failed to save the license; ask for the key again")
	}
	s.logInfo("free key installed (License Key Terms %s)", termsVersion)
	return &sescoutv1.RequestFreeKeyResponse{Status: s.buildStatus()}, nil
}

// confirmHeld asks the platform about the license the hub holds before a free key replaces it: it
// may only have been out of contact, or renewed since its last day, and then it goes on here and
// errLicenseInForce is returned. One the platform refused is not asked about again. Without an
// answer there will be none about a free key either.
func (s *LicenseService) confirmHeld(ctx context.Context, fp fingerprint.Vector, fpPrev *fingerprint.Vector) error {
	held := s.manager.Data()
	if held == nil || held.TTL == 0 || s.manager.PlatformRefused() {
		return nil
	}
	result, err := s.provider.Validate(ctx, held.LicenseKey, fp, fpPrev)
	var perm *licensing.PermanentError
	switch {
	case errors.As(err, &perm):
		return nil
	case err != nil:
		s.logWarn("free key: asking about the license held failed: %v", err)
		return freeKeyError(err)
	}
	if refusal := s.acceptCertificate(result); refusal != "" {
		return status.Error(codes.Unavailable, refusal)
	}
	unlock := s.manager.LockInstall()
	defer unlock()
	if s.manager.Holds(held) {
		if err := s.installLocked(ctx, result.PEM); err != nil {
			s.logWarn("free key: storing the confirmed license failed: %v", err)
			return status.Error(codes.Internal, "failed to save the license; try again")
		}
	}
	if s.keepsLicense() {
		return errLicenseInForce
	}
	return nil
}

// freeKeyError translates a failed request. A refusal of the platform carries its own code and
// wording for the administrator. Everything else — no network, a proxy's own 403, a throttle —
// is no answer: Unavailable, with what to check. The UI shows the text as it is.
func freeKeyError(err error) error {
	code := codes.Unavailable
	var perm *licensing.PermanentError
	if errors.As(err, &perm) && perm.Code != "" {
		code = codes.FailedPrecondition
	}
	return status.Error(code, platformMessage(err))
}
