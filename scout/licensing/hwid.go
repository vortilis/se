// hwid.go binds air-gapped licenses to the hub they were issued for: its cluster
// and its namespace.
//
// An air-gapped license (TTL == 0) has no online path and no fingerprint
// vector to compare; what identifies its hub is the HWID it was issued
// for — the HWID-xxxx-… DisplayID of the cluster vector (fingerprint). Without the
// comparison any air-gapped file would work on any cluster: validateAndApply calls
// verifyHWID for every TTL == 0 license, and ImportLicense calls LocalHWIDs to refuse a
// file for another hub before writing anything.
package licensing

import (
	"context"
	"strings"

	"vortilis.com/vorpilot/internal/enterprise/fingerprint"
)

const (
	// hwidMismatchReason explains an air-gapped license installed on a hub it was not
	// issued for. The fix is a license for THIS hub's HWID, which the license screen
	// shows next to the message.
	hwidMismatchReason = "This license was issued for another hub. " +
		"Request a license for this hub's HWID."

	// hwidUnavailableReason: the cluster's identity could not be read (the kube-system
	// namespace is unreachable or not readable), so the license cannot be checked.
	// The manager retries on every expiry tick (RecomputeState), so a transient API-server
	// failure heals by itself.
	hwidUnavailableReason = "The cluster's hardware ID could not be read, so the license cannot be checked yet. " +
		"Make sure VorPilot can read the kube-system namespace."
)

// verifyHWID checks that an air-gapped license was issued for this hub, returning
// false when it has already transitioned the manager to StateInvalid.
//
// The license's HWID must equal this hub's DisplayID under the current fingerprint
// scheme or the previous one, so a scheme bump does not drop every installed license. An
// empty HWID never matches: an air-gapped license without one was not issued for anything.
// An identity that cannot be collected invalidates too — the same rule verifyIdentity
// applies to online licenses — but the license is parked (parkUnidentified).
func (m *LicenseManager) verifyHWID(data *LicenseData) bool {
	ctx, cancel := context.WithTimeout(context.Background(), identityReadTimeout)
	defer cancel()
	ids, err := m.LocalHWIDs(ctx)
	if err != nil {
		m.logIdentityFailure("cluster HWID unavailable, treating air-gapped license as invalid until it can be read: %v", err)
		m.parkUnidentified(data)
		return false
	}
	if HWIDMatches(data.HWID, ids) {
		return true
	}
	m.logIdentityFailure("air-gapped license HWID %q does not match this cluster (%v), treating as invalid", data.HWID, ids)
	reason := hwidMismatchReason
	m.applyState(nil, StateInvalid, &reason, false)
	return false
}

// parkUnidentified ends a license that cannot be checked because the cluster's identity is
// unreadable, and keeps it for RecomputeState to retry on every tick: nothing else re-reads a
// license whose file has not changed, and ClusterProvider does not cache a failure, so a
// transient API-server error must not cost a licensed hub its seats until a restart. The reason
// is a local one (verdict=false).
func (m *LicenseManager) parkUnidentified(data *LicenseData) {
	reason := hwidUnavailableReason
	m.applyState(nil, StateInvalid, &reason, false)
	m.mu.Lock()
	m.identityPending = data
	m.mu.Unlock()
}

// LocalHWIDs returns this hub's DisplayIDs: the current scheme first, then the
// previous one when a bridge build provides it. Errors when no identity can be read
// (after the one retry getVectorWithRetry allows).
func (m *LicenseManager) LocalHWIDs(ctx context.Context) ([]string, error) {
	m.mu.RLock()
	fpp := m.fpProvider
	m.mu.RUnlock()

	local, err := getVectorWithRetry(ctx, fpp)
	if err != nil {
		return nil, err
	}
	if !local.IsIdentity() {
		return nil, fingerprint.ErrNoIdentity
	}
	ids := []string{local.DisplayID()}
	if prev, prevErr := getPrevVectorVia(ctx, fpp); prevErr == nil && prev != nil {
		ids = append(ids, prev.DisplayID())
	}
	return ids, nil
}

// HWIDMatches reports whether a license's HWID is one of the local DisplayIDs. An empty
// HWID matches nothing. Case and surrounding space are ignored: the HWID in an air-gapped
// license is whatever someone typed when asking for it, and Scout itself prints it in
// lower-case hex — a capitalized copy names the same cluster.
func HWIDMatches(hwid string, local []string) bool {
	hwid = strings.TrimSpace(hwid)
	if hwid == "" {
		return false
	}
	for _, id := range local {
		if strings.EqualFold(id, hwid) {
			return true
		}
	}
	return false
}
