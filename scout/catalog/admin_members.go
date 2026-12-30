// admin_members.go is the catalog's membership view for the visibility admin
// API (ClusterVisibilityService). The admin API lists effective
// policies of every member and flags document entries without a member as
// orphans, so it needs the admin-complete member set AND to know whether that
// set is complete: before the registry delivered its first snapshot every
// agent entry would look like an orphan. WaitReady cannot answer that — past
// the readiness deadline it serves the partial view without an error — hence
// the explicit allSourcesReady.
package catalog

import (
	"sort"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
)

// AdminMember is one catalog member as the admin API lists it.
type AdminMember struct {
	// Key is the cluster id (kubeconfig context or rc-<uuid>).
	Key string
	// Provider is the provider of the published record: a kubeconfig context
	// equal to an agent id wins the key, so that agent is not a member.
	Provider pbv1.ClusterProvider
	// DisplayName is the published name (agent names after the naming rule, resolve.go).
	DisplayName string
}

// MemberState is one member as the hub's metrics count it.
type MemberState struct {
	Key      string
	Provider pbv1.ClusterProvider
	Status   pbv1.ClusterStatus
}

// MemberStates returns every member of the current epoch's canonical view
// with its provider and status; ErrNotRunning outside an epoch.
func (c *Catalog) MemberStates() ([]MemberState, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	state := c.state
	if state == nil || state.closed {
		return nil, ErrNotRunning
	}
	members := make([]MemberState, 0, len(state.view))
	for key, record := range state.view {
		members = append(members, MemberState{Key: key, Provider: record.GetProvider(), Status: record.GetStatus()})
	}
	return members, nil
}

// AdminMembers returns every member of the current epoch's canonical view in
// key order, ignoring visibility, and whether every source (kubeconfig and
// registry) has delivered its first snapshot in this epoch. It does not wait:
// allSourcesReady stays false after the readiness deadline until the late
// source reports. Outside an epoch it fails with ErrNotRunning.
func (c *Catalog) AdminMembers() (members []AdminMember, allSourcesReady bool, err error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	state := c.state
	if state == nil || state.closed {
		return nil, false, ErrNotRunning
	}
	members = make([]AdminMember, 0, len(state.view))
	for key, record := range state.view {
		members = append(members, AdminMember{Key: key, Provider: record.GetProvider(), DisplayName: record.GetName()})
	}
	sort.Slice(members, func(i, j int) bool { return members[i].Key < members[j].Key })
	allSourcesReady = true
	for _, source := range state.sources {
		if !source.isReady {
			allSourcesReady = false
			break
		}
	}
	return members, allSourcesReady, nil
}
