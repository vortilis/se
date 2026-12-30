// vector.go is a hub's identity as it is stored and sent: the version of the scheme and the
// hash of its only signal, the kube-system namespace UID with the hub's namespace
// (ClusterProvider). How the hash is made: scheme.go.
package fingerprint

import (
	"errors"
	"fmt"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// ErrNoIdentity means there is no usable identity: no provider is wired, or the cluster
// gave none. Callers treat it as "no provable identity" and invalidate the license.
var ErrNoIdentity = errors.New("fingerprint: no identity")

// Vector is a hub's identity: schema version plus name→hash. A map with one entry, because
// that is the shape of the wire and of every signed certificate, short keys included.
type Vector struct {
	Version int               `json:"v"`
	Signals map[string]string `json:"s"`
}

// IsIdentity reports whether the vector names a hub at all. Callers treat false as "no
// identity" rather than skipping the check; the platform refuses such a vector too.
func (v Vector) IsIdentity() bool {
	return v.Signals[SigClusterUID] != ""
}

// hwidHexLen is how many hex characters the HWID-XXXX-…-XXXX form consumes (6 groups × 4).
const hwidHexLen = 24

// DisplayID is the HWID: the identity in the HWID-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX form, from
// the first 24 hex characters of the hash. People read it off the License page, and an
// air-gapped license is issued for it. Empty when the vector is not an identity.
func (v Vector) DisplayID() string {
	hash := v.Signals[SigClusterUID]
	if len(hash) < hwidHexLen {
		return ""
	}
	return fmt.Sprintf("HWID-%s-%s-%s-%s-%s-%s",
		hash[0:4], hash[4:8], hash[8:12], hash[12:16], hash[16:20], hash[20:24])
}

// logWarn emits a warning, tolerating a nil logger so tests need not supply one. A failure
// to read the identity must never be swallowed: it can invalidate a license, and the log
// line is the ONLY way an operator can tell an RBAC denial from a real absence.
func logWarn(log *logpkg.Logger, format string, args ...any) {
	if log != nil {
		log.TypedWarnf(logpkg.LogTypeLicensing, format, args...)
	}
}
