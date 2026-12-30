// path.go parses the kube-proxy URL /kube/<cid>/<path>.
//
// <cid> is the cluster id in base64url without padding: kubeconfig context
// names are arbitrary strings (EKS uses ARNs with ':' and '/'), and client-go
// builds request paths from the decoded URL path, so a raw id could not be
// told apart from the API path that follows it. The checks are strict where
// they decide which cluster is reached — the cid segment, and dot segments
// anywhere, which a path cleaner would resolve into another cluster's prefix —
// and none elsewhere: the API path and query go to the cluster escaped as
// they came (services/.../proxy/<anything>, kubectl get --raw).
package kubeaccess

import (
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// PathPrefix is the URL prefix the edge routes to the kube-proxy.
const PathPrefix = "/kube/"

// errBadPath is answered 404: the URL names no cluster.
var errBadPath = errors.New("the URL does not name a cluster")

// EncodeClusterID is the <cid> segment of clusterID.
func EncodeClusterID(clusterID string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(clusterID))
}

// kubePath is a parsed proxy URL.
type kubePath struct {
	clusterID string
	// rawAPIPath is the escaped API path after the cid, always starting with
	// "/" ("/" when the URL ends at the cid).
	rawAPIPath string
}

// parseKubePath parses the escaped request path.
func parseKubePath(escapedPath string) (kubePath, error) {
	rest, ok := strings.CutPrefix(escapedPath, PathPrefix)
	if !ok {
		return kubePath{}, errBadPath
	}
	cid, apiPath, _ := strings.Cut(rest, "/")
	clusterID, err := decodeClusterID(cid)
	if err != nil {
		return kubePath{}, err
	}
	apiPath = "/" + apiPath
	if hasDotSegment(apiPath) {
		return kubePath{}, errBadPath
	}
	return kubePath{clusterID: clusterID, rawAPIPath: apiPath}, nil
}

func decodeClusterID(cid string) (string, error) {
	if cid == "" || strings.ContainsAny(cid, "%=") {
		return "", errBadPath
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(cid)
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) {
		return "", errBadPath
	}
	clusterID := string(raw)
	for _, r := range clusterID {
		if unicode.IsControl(r) {
			return "", errBadPath
		}
	}
	return clusterID, nil
}

// hasDotSegment reports a "." or ".." segment, escaped or not, in the path as
// sent or as a server that decodes %2F before splitting it would read it.
func hasDotSegment(escapedPath string) bool {
	decoded, err := url.PathUnescape(escapedPath)
	if err != nil {
		return true
	}
	for _, segment := range strings.Split(decoded, "/") {
		if segment == "." || segment == ".." {
			return true
		}
	}
	return false
}

// targetURL joins the cluster's server URL (keeping its own path prefix —
// Rancher-style /k8s/clusters/<id>) with the API path and query.
func targetURL(server *url.URL, path kubePath, rawQuery string) (*url.URL, error) {
	target := *server
	rawPath := strings.TrimSuffix(server.EscapedPath(), "/") + path.rawAPIPath
	decoded, err := url.PathUnescape(rawPath)
	if err != nil {
		return nil, errBadPath
	}
	target.Path = decoded
	target.RawPath = rawPath
	target.RawQuery = rawQuery
	return &target, nil
}
