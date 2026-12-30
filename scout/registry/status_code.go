// status_code.go maps the credential cache errors that carry no clusteraccess
// category to gRPC codes for k8sstatus; the application plugs
// StatusCode in with k8sstatus.SetClassifiers. Revoked, deleted, unavailable
// and capacity are already categorized (access_cache.go, access_store.go).
package registry

import (
	"errors"

	"google.golang.org/grpc/codes"
)

// StatusCode classifies ErrAccessCredentialCacheClosed (shutdown) as
// Unavailable. It has no clusteraccess category on purpose: the core's log
// watcher retries on ErrUnavailable, and a closed cache is not worth retrying.
func StatusCode(err error, _ string) (codes.Code, bool) {
	if errors.Is(err, ErrAccessCredentialCacheClosed) {
		return codes.Unavailable, true
	}
	return codes.OK, false
}
