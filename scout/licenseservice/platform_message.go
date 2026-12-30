// platform_message.go turns a failed call to the licensing platform into the sentence the
// administrator reads on the License page. The error itself — Go's wording,
// URLs, codes — goes to the hub's log at the call; the page says what to check.
package licenseservice

import (
	"crypto/tls"
	"errors"
	"net/url"
	"strings"

	"vortilis.com/vorpilot/internal/enterprise/licensing"
)

// platformMessage returns the platform's own words when it refused, otherwise why there is no
// answer: the hub does not get through, something replaces the certificate on the way, or the
// platform itself failed.
func platformMessage(err error) string {
	host := strings.TrimSuffix(licensing.PlatformURL, "/license")

	var refused *licensing.PermanentError
	if errors.As(err, &refused) && refused.Code != "" {
		return refused.Message
	}
	var badCertificate *tls.CertificateVerificationError
	if errors.As(err, &badCertificate) {
		return "The hub does not trust the certificate it got from " + host + ". Check for a proxy that replaces it."
	}
	var notSent *url.Error
	// A refusal without the platform's code is a proxy's own page: the hub did not get through.
	if refused != nil || errors.As(err, &notSent) || errors.Is(err, licensing.ErrForeignAnswer) {
		return "The hub cannot reach the licensing service. Check that it can open " + host + "."
	}
	return "The licensing service has a problem now. Try again in a few minutes, or write to support@vortilis.com."
}
