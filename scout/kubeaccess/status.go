// status.go writes the kube-proxy's own answers as metav1.Status — the body
// kubectl understands — and maps the errors of the cluster path onto them.
//
// kubectl drops the message of a 401 in ordinary commands (its discovery
// replaces it with a generic text, as client-go's does for every client), but
// prints every Warning header. So every 401 of the proxy, and the refused
// impersonation, carries the same text as a "299" warning too. Each reason
// that only the token's owner can cause has its own text (lease to renew,
// idle, expired); an unknown token and a wrong secret share one, so the answer
// never confirms a guessed token id.
//
// A hidden, unknown or removed cluster is 404 with the same text, so the
// answer never reveals that a cluster exists; a known cluster that cannot be
// reached is 503.
package kubeaccess

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/enterprise/remotecluster"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/kubernetes"
)

// Messages of the proxy's own answers. They name what the user can do.
const (
	msgUnauthorized      = "the kubectl token is invalid, revoked or expired; download a new kubeconfig from VorPilot"
	msgExpired           = "the kubectl token has expired; download a new kubeconfig from VorPilot"
	msgIdleFmt           = "the kubectl token expired after %s without use; download a new kubeconfig from VorPilot"
	msgLeaseExpiredFmt   = "VorPilot kubectl access of %s needs renewal: sign in as this user at %s"
	msgDisabled          = "kubectl access is turned off for this user by an administrator"
	msgBlocked           = "an administrator blocked this user on the hub"
	msgSeatFreedFmt      = "an administrator freed this user's seat on the hub; try again in %d min"
	msgNotFound          = "the cluster does not exist or kubectl access to it is not allowed"
	msgImpersonate       = "impersonation (kubectl --as / --as-group) is not available through VorPilot"
	msgReservedUser      = "this user name cannot be used for kubectl access"
	msgNoLicense         = "kubectl access is not available on this hub"
	msgPolicyNotLoaded   = "kubectl access is not ready yet; try again in a moment"
	msgUnreachable       = "the cluster cannot be reached through the hub right now"
	msgAgentOffline      = "the cluster's agent is not connected to the hub"
	msgClusterRejected   = "the cluster rejected the hub's credentials"
	msgClusterRedirected = "the cluster answered with a redirect, which kubectl access does not follow"
	msgTooMany           = "too many concurrent kubectl requests; try again later"
	msgAccessChanged     = "kubectl access changed while the request started; try again"
	msgInterrupted       = "kubectl access changed before the cluster answered; check whether the request was carried out"
	msgInternal          = "kube-proxy internal error"
	msgUnsupportedCreds  = "kubectl through the hub does not support this cluster: it authenticates with an exec plugin, an auth-provider or basic auth"
)

// idleMessage names the policy's idle period, in days when it is whole days
// (the policy sets it in days).
func idleMessage(idle time.Duration) string {
	period := idle.String()
	if days := idle / (24 * time.Hour); days > 0 && idle%(24*time.Hour) == 0 {
		period = strconv.Itoa(int(days)) + " days"
		if days == 1 {
			period = "1 day"
		}
	}
	return fmt.Sprintf(msgIdleFmt, period)
}

// writeStatus writes a Failure status with code and message; warning adds the
// message as a Warning header as well.
func writeStatus(w http.ResponseWriter, code int, message string, warning bool) {
	if warning {
		w.Header().Add("Warning", `299 - `+strconv.Quote(message))
	}
	body, _ := json.Marshal(metav1.Status{
		TypeMeta: metav1.TypeMeta{Kind: "Status", APIVersion: "v1"},
		Status:   metav1.StatusFailure,
		Message:  message,
		Reason:   reasonFor(code),
		Code:     int32(code),
	})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_, _ = w.Write(body)
}

func reasonFor(code int) metav1.StatusReason {
	switch code {
	case http.StatusUnauthorized:
		return metav1.StatusReasonUnauthorized
	case http.StatusForbidden:
		return metav1.StatusReasonForbidden
	case http.StatusNotFound:
		return metav1.StatusReasonNotFound
	case http.StatusTooManyRequests:
		return metav1.StatusReasonTooManyRequests
	case http.StatusServiceUnavailable:
		return metav1.StatusReasonServiceUnavailable
	case http.StatusBadGateway:
		return metav1.StatusReasonInternalError
	default:
		return metav1.StatusReasonInternalError
	}
}

// clusterErrorStatus maps an error of resolving or reaching a cluster.
func clusterErrorStatus(err error) (int, string) {
	switch {
	case errors.Is(err, ErrUnsupportedCredential):
		return http.StatusServiceUnavailable, msgUnsupportedCreds
	case errors.Is(err, visibility.ErrVisibilityNotLoaded):
		return http.StatusServiceUnavailable, msgPolicyNotLoaded
	case errors.Is(err, visibility.ErrNotVisible),
		errors.Is(err, kubernetes.ErrClusterContextNotFound),
		errors.Is(err, registry.ErrAccessCredentialDeleted),
		status.Code(err) == codes.NotFound:
		return http.StatusNotFound, msgNotFound
	case errors.Is(err, remotecluster.ErrTunnelAgentNotConnected):
		return http.StatusServiceUnavailable, msgAgentOffline
	case errors.Is(err, errGuardRefused):
		return http.StatusInternalServerError, msgInternal
	default:
		return http.StatusServiceUnavailable, msgUnreachable
	}
}

// isLongLived reports a request that may stay open indefinitely: an upgrade
// (exec, attach, cp, port-forward), a watch — by the parameter or the old
// /watch/ path — or a followed log.
func isLongLived(r *http.Request) bool {
	query := r.URL.Query()
	return isUpgrade(r) || isSet(query["watch"]) || isSet(query["follow"]) || watchPath.MatchString(r.URL.Path)
}

var watchPath = regexp.MustCompile(`^` + PathPrefix + `[^/]+/(api/[^/]+|apis/[^/]+/[^/]+)/watch/`)

// isSet reads a boolean query parameter as the API server does
// (runtime.Convert_Slice_string_To_bool): everything but "0" and "false" is
// true. The Python client sends "True".
func isSet(values []string) bool {
	return len(values) > 0 && values[0] != "0" && !strings.EqualFold(values[0], "false")
}

// isUpgrade reports a connection upgrade (SPDY or WebSocket).
func isUpgrade(r *http.Request) bool {
	for _, value := range r.Header.Values("Connection") {
		for _, token := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return r.Header.Get("Upgrade") != ""
			}
		}
	}
	return false
}
