// client_registrations.go is the consumer side of the registration catalog
// contract: a paged ListRegistrations that assembles one atomic snapshot and a
// thin WatchRegistrations wrapper. Chunk assembly and snapshot/change semantics
// deliberately live in the catalog source, not here, so this seam stays a pure
// transport adapter that fakes can replace.
package registry

import (
	"context"
	"errors"
	"fmt"

	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

// ErrRegistrationListInconsistent means the gateway broke the paged list
// contract: pages of one list disagree on resource_version, a page carries no
// revision, or a continue token repeats. The caller should retry the list from
// the first page; the partial result is never returned.
var ErrRegistrationListInconsistent = errors.New("registry registration list is inconsistent")

// RegistrationStream is the serial receive side of one WatchRegistrations
// stream. Messages are returned exactly as sent: snapshot chunks are not
// assembled and changes are not interpreted. Recv unblocks when the ctx passed
// to WatchRegistrations is cancelled.
type RegistrationStream interface {
	Recv() (*controlv1.WatchRegistrationsResponse, error)
}

// RegistrationSource is the catalog-facing seam over the registration
// list/watch contract.
type RegistrationSource interface {
	// ListRegistrations returns every registration of one atomic list together
	// with its opaque resource_version. pageSize 0 uses the server default.
	ListRegistrations(ctx context.Context, pageSize uint32) ([]*controlv1.RemoteClusterRegistration, string, error)
	// WatchRegistrations opens a stream resuming strictly after
	// afterResourceVersion; an empty cursor starts with a full snapshot.
	WatchRegistrations(ctx context.Context, afterResourceVersion string) (RegistrationStream, error)
}

// ListRegistrations follows continue tokens until the last page and verifies
// that every page belongs to the same resource_version. Each page is a separate
// unary call bounded by the registry RPC timeout; the whole walk is bounded by
// ctx. RPC errors are returned unwrapped so status codes stay inspectable.
func (c *Client) ListRegistrations(ctx context.Context, pageSize uint32) ([]*controlv1.RemoteClusterRegistration, string, error) {
	var (
		registrations   []*controlv1.RemoteClusterRegistration
		resourceVersion string
		continueToken   string
	)
	// Every issued token is remembered so a gateway cycling tokens cannot keep
	// the walk alive forever. The set is bounded by the page count of one list.
	seenTokens := map[string]struct{}{}
	for page := 0; ; page++ {
		response, err := c.listRegistrationsPage(ctx, &controlv1.ListRegistrationsRequest{PageSize: pageSize, ContinueToken: continueToken})
		if err != nil {
			return nil, "", err
		}
		if response == nil || response.GetResourceVersion() == "" {
			return nil, "", fmt.Errorf("%w: page %d has no resource version", ErrRegistrationListInconsistent, page)
		}
		if page == 0 {
			resourceVersion = response.GetResourceVersion()
		} else if response.GetResourceVersion() != resourceVersion {
			return nil, "", fmt.Errorf("%w: page %d resource version %q differs from %q",
				ErrRegistrationListInconsistent, page, response.GetResourceVersion(), resourceVersion)
		}
		registrations = append(registrations, response.GetRegistrations()...)
		continueToken = response.GetContinueToken()
		if continueToken == "" {
			return registrations, resourceVersion, nil
		}
		if _, repeated := seenTokens[continueToken]; repeated {
			return nil, "", fmt.Errorf("%w: page %d repeats a continue token", ErrRegistrationListInconsistent, page)
		}
		seenTokens[continueToken] = struct{}{}
	}
}

func (c *Client) listRegistrationsPage(ctx context.Context, request *controlv1.ListRegistrationsRequest) (*controlv1.ListRegistrationsResponse, error) {
	callCtx, cancel := context.WithTimeout(ctx, c.rpcTimeout)
	defer cancel()
	return c.client.ListRegistrations(callCtx, request)
}

// WatchRegistrations opens a long-lived stream. The caller owns cancellation
// through ctx; the unary RPC timeout is not applied because it would terminate
// every healthy watch.
func (c *Client) WatchRegistrations(ctx context.Context, afterResourceVersion string) (RegistrationStream, error) {
	return c.client.WatchRegistrations(ctx, &controlv1.WatchRegistrationsRequest{AfterResourceVersion: afterResourceVersion})
}

var _ RegistrationSource = (*Client)(nil)
