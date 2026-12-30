// platform_message_test.go covers what the License page says after a failed call to the
// licensing platform: the platform's own refusal word for word, or what to check, and never
// the technical error, which is in the hub's log.
package licenseservice

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"vortilis.com/vorpilot/internal/enterprise/licensing"
)

// sendFailed is a request that got no HTTP answer, as the platform client returns it.
func sendFailed(cause error) error {
	return fmt.Errorf("HTTP request: %w", &url.Error{Op: "Post", URL: licensing.PlatformURL + "/activate", Err: cause})
}

func TestPlatformMessage(t *testing.T) {
	const unreachable = "The hub cannot reach the licensing service. Check that it can open https://api"
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"refused by the platform": {&licensing.PermanentError{StatusCode: 404, Code: "invalid_key", Message: "License key not found"}, "License key not found"},
		"time-out":                {sendFailed(context.DeadlineExceeded), unreachable},
		"a proxy's own 403":       {&licensing.PermanentError{StatusCode: 403, Message: "license-platform API error (403)"}, unreachable},
		"a proxy's page":          {fmt.Errorf("license-platform API (200)%w", licensing.ErrForeignAnswer), unreachable},
		"a replaced certificate":  {sendFailed(&tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}), "The hub does not trust the certificate it got from https://api"},
		"the platform failed":     {errors.New("license-platform API error (503)"), "The licensing service has a problem now."},
	} {
		got := platformMessage(tc.err)
		if !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
		for _, technical := range []string{"HTTP request", "Post ", "deadline", "x509", "API"} {
			if strings.Contains(got, technical) {
				t.Errorf("%s: %q quotes the technical error", name, got)
			}
		}
	}
}
