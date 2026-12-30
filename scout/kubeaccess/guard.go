// guard.go is the kube-proxy's last check before the network: the innermost
// RoundTripper of every cluster transport, below client-go's auth wrappers,
// so it sees the headers exactly as they leave for the cluster.
//
// It exists because the proxy forwards a request it did not build. client-go
// stamps no impersonation at all when a request already carries
// Impersonate-User, and its bearer wrappers keep an Authorization that is
// already there: one header left over from the client would send the request
// with the hub's own permissions, as whoever the client named. The handler
// strips and refuses those headers first; the guard makes sure, on the wire,
// that the request carries exactly the impersonation the caller is entitled
// to and the cluster credential — never the caller's hub token, and no
// impersonation header in another spelling (headerKey).
package kubeaccess

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
)

// errGuardRefused is a request the guard would not send. It is a bug in the
// proxy, never a client error: the handler answers 500 and logs it.
var errGuardRefused = errors.New("kube-proxy refused to send a request with unexpected credentials")

// wireExpectation is what one proxied request must carry on the wire.
type wireExpectation struct {
	user   string
	groups []string
	// tokenAuth: the cluster credential is a bearer token, so Authorization
	// must be present; otherwise (client certificate) it must be absent.
	tokenAuth bool
	// hubToken is the caller's kubectl token, which must never leave.
	hubToken string
}

type wireExpectationKey struct{}

func withWireExpectation(ctx context.Context, expectation wireExpectation) context.Context {
	return context.WithValue(ctx, wireExpectationKey{}, expectation)
}

// guardTransport checks every request against the expectation in its
// context; a request without one is refused.
type guardTransport struct {
	next http.RoundTripper
}

func (g guardTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	expectation, ok := req.Context().Value(wireExpectationKey{}).(wireExpectation)
	if !ok || !expectation.allows(req.Header) {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errGuardRefused
	}
	return g.next.RoundTrip(req)
}

// allows checks the impersonation and credential headers of a request.
func (e wireExpectation) allows(header http.Header) bool {
	if e.user == "" {
		return false
	}
	if users := header.Values("Impersonate-User"); len(users) != 1 || users[0] != e.user {
		return false
	}
	if !slices.Equal(header.Values("Impersonate-Group"), e.groups) {
		return false
	}
	for name := range header {
		key := headerKey(name)
		if key == "Impersonate-Uid" || strings.HasPrefix(key, "Impersonate-Extra-") {
			return false
		}
		// An impersonation or credential header stored in any other spelling
		// (underscores, lower case) is never ours: rewrite sets only the
		// canonical Impersonate-User and Impersonate-Group, and header.Values
		// below would not see another key the API server still reads.
		if (strings.HasPrefix(key, "Impersonate-") || key == "Authorization") && name != key {
			return false
		}
	}
	authorization := header.Values("Authorization")
	if !e.tokenAuth {
		return len(authorization) == 0
	}
	if len(authorization) != 1 {
		return false
	}
	value := authorization[0]
	return value != "" && value != "Bearer "+e.hubToken && !strings.HasPrefix(value, "Bearer "+TokenPrefix)
}
