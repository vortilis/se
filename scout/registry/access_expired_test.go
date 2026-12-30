// access_expired_test.go pins that an expired access credential stays
// "expired" however it is read again: the store reads it as a stale read whose
// cause is the expiry, the registry service answers it with
// ACCESS_CREDENTIAL_EXPIRED, and Scout's access cache keeps that cause on a
// fresh entry and on a watch that ends on it or resumes into it — so health
// reads UNHEALTHY at once, not a transient "unavailable" — without passing the
// registry's gRPC status on, until a new credential clears it.
package registry

import (
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
)

func TestAccessCredentialRegistryStatus_ExpiredCarriesItsReason(t *testing.T) {
	expired := accessCredentialRegistryStatusError(errors.Join(ErrAccessCredentialStale, ErrAccessCredentialExpired))
	if status.Code(expired) != codes.FailedPrecondition || tunnelwire.ReasonOf(expired) != tunnelwire.ReasonAccessCredentialExpired {
		t.Fatalf("expired read = %v, want FailedPrecondition with ACCESS_CREDENTIAL_EXPIRED", expired)
	}
	stale := accessCredentialRegistryStatusError(ErrAccessCredentialStale)
	if status.Code(stale) != codes.FailedPrecondition || tunnelwire.ReasonOf(stale) != "" {
		t.Fatalf("other stale read = %v, want FailedPrecondition without a reason", stale)
	}
}

func TestRegistryReadError_KeepsOnlyTheExpiry(t *testing.T) {
	expired := registryReadError("initial access credential read",
		tunnelwire.Error(codes.FailedPrecondition, tunnelwire.ReasonAccessCredentialExpired, "access credential is expired"))
	if !errors.Is(expired, ErrAccessCredentialExpired) {
		t.Fatalf("expired = %v, want ErrAccessCredentialExpired", expired)
	}
	if _, ok := status.FromError(expired); ok {
		t.Fatalf("expired = %v carries the registry's gRPC status", expired)
	}
	other := registryReadError("initial access credential read", status.Error(codes.Unauthenticated, "registry client refused"))
	if errors.Is(other, ErrAccessCredentialExpired) || status.Code(other) == codes.Unauthenticated {
		t.Fatalf("other = %v; a registry Unauthenticated must not reach callers as one", other)
	}
}

// expiredAccessSource is a registry that holds only an expired credential.
type expiredAccessSource struct{}

func (expiredAccessSource) GetAccessCredential(context.Context, string) (*controlv1.GetAccessCredentialResponse, error) {
	return nil, tunnelwire.Error(codes.FailedPrecondition, tunnelwire.ReasonAccessCredentialExpired, "access credential is expired")
}

func (expiredAccessSource) WatchAccessCredential(context.Context, *controlv1.WatchAccessCredentialRequest) (AccessCredentialStream, error) {
	return nil, tunnelwire.Error(codes.FailedPrecondition, tunnelwire.ReasonAccessCredentialExpired, "access credential is expired")
}

// A Scout replica that never held the credential — restarted, or a new
// leader — reads it as expired, not as unavailable.
func TestAccessCredentialCache_FreshEntryOnAnExpiredCredentialIsExpired(t *testing.T) {
	cache := newTestAccessCache(t, expiredAccessSource{}, 4, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := cache.Resolve(ctx, "rc-expired")
	if !errors.Is(err, ErrAccessCredentialExpired) || !errors.Is(err, ErrAccessCredentialUnavailable) {
		t.Fatalf("Resolve = %v, want unavailable because expired", err)
	}
	// The watch retries; every answer keeps the cause.
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) {
		if _, err := cache.Resolve(ctx, "rc-expired"); !errors.Is(err, ErrAccessCredentialExpired) {
			t.Fatalf("Resolve after a retry = %v, want still expired", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A credential that expires while this Scout watches it: the watch ends with
// ACCESS_CREDENTIAL_EXPIRED, the resumed watch answers the same, and both keep
// the cause; the agent's next credential clears it at once.
func TestAccessCredentialCache_ExpiredInTheWatchStaysExpiredUntilANewCredential(t *testing.T) {
	credential := accessCacheCredential("rc-watch", 3, time.Now().Add(time.Hour))
	source := newAccessCacheFakeSource(credential)
	first, resumed, renewed := newAccessCacheFakeStream(), newAccessCacheFakeStream(), newAccessCacheFakeStream()
	source.streams <- first
	source.streams <- resumed
	source.streams <- renewed
	cache := newTestAccessCache(t, source, 4, nil)

	resolved := resolveAccessCredentialAsync(cache, "rc-watch")
	_ = receiveWatchRequest(t, source.watchRequests)
	first.send(accessCacheUpsert("uid-watch", "31", credential))
	if result := receiveResolveResult(t, resolved); result.err != nil {
		t.Fatal(result.err)
	}
	expired := tunnelwire.Error(codes.FailedPrecondition, tunnelwire.ReasonAccessCredentialExpired, "access credential is expired")
	assertExpired := func(when string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cache.Resolve(ctx, "rc-watch"); !errors.Is(err, ErrAccessCredentialExpired) {
			t.Fatalf("Resolve %s = %v, want unavailable because expired", when, err)
		}
	}

	first.fail(expired)
	if request := receiveWatchRequest(t, source.watchRequests); request.GetAfterResourceVersion() != "31" {
		t.Fatalf("resume cursor = %#v", request)
	}
	assertExpired("after the watch ended on the expiry")
	resumed.fail(expired)
	_ = receiveWatchRequest(t, source.watchRequests)
	assertExpired("after the resumed watch")

	renewed.send(accessCacheUpsert("uid-watch", "32", accessCacheCredential("rc-watch", 4, time.Now().Add(time.Hour))))
	_ = waitForAccessRevision(t, cache, "rc-watch", 4)
}
