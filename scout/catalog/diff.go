// diff.go turns canonical-view mutations into canonical changes and translates
// each change for one viewer.
//
// A canonical change is {key, old, new} over the admin-complete view. Whether
// it is an ADDED, MODIFIED or REMOVED depends on the viewer: a key-collision
// transition (agent rc-X ↔ direct rc-X) is a MODIFIED/CONFIGURATION for a
// viewer who sees both records, an ADDED of the direct record for a viewer who
// could not see the agent, and a REMOVED for the reverse. A MODIFIED
// is always emitted under the same key, which is what lets the UI replace the
// record in place (it ignores ADDED for a context it already has).
package catalog

import (
	"sort"

	"google.golang.org/protobuf/proto"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
)

// change is one key's transition in the canonical view. old/new nil = absent.
type change struct {
	key        string
	old, new   *pbv1.Cluster
	changeType pbv1.ClusterUpdate_ChangeType
}

// diffViews compares two canonical views and returns the changed keys in key
// order (deterministic fan-out order).
func diffViews(oldView, newView map[string]*pbv1.Cluster) []change {
	keys := make([]string, 0, len(newView))
	for key := range newView {
		keys = append(keys, key)
	}
	for key := range oldView {
		if _, still := newView[key]; !still {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	var changes []change
	for _, key := range keys {
		if c, changed := diffRecord(key, oldView[key], newView[key]); changed {
			changes = append(changes, c)
		}
	}
	return changes
}

// diffRecord reports the change of one key, if any.
func diffRecord(key string, oldRecord, newRecord *pbv1.Cluster) (change, bool) {
	if oldRecord == newRecord || (oldRecord != nil && newRecord != nil && proto.Equal(oldRecord, newRecord)) {
		return change{}, false
	}
	return change{key: key, old: oldRecord, new: newRecord, changeType: deriveChangeType(oldRecord, newRecord)}, true
}

// deriveChangeType classifies a transition when no source supplied a type.
// ADDED/REMOVED carry UNSPECIFIED (as ClusterManager does). A provider flip is
// the collision transition → CONFIGURATION. An agent change of name or phase
// is METADATA; of health alone STATUS_ONLY. A direct change
// is CONFIGURATION when the endpoint or identity moved, METADATA when only
// naming moved, STATUS_ONLY otherwise.
func deriveChangeType(oldRecord, newRecord *pbv1.Cluster) pbv1.ClusterUpdate_ChangeType {
	switch {
	case oldRecord == nil || newRecord == nil:
		return pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED
	case oldRecord.GetProvider() != newRecord.GetProvider():
		return pbv1.ClusterUpdate_CHANGE_TYPE_CONFIGURATION
	case newRecord.GetProvider() == pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE &&
		oldRecord.GetName() == newRecord.GetName() && oldRecord.GetPhase() == newRecord.GetPhase():
		return pbv1.ClusterUpdate_CHANGE_TYPE_STATUS_ONLY
	case newRecord.GetProvider() == pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE:
		return pbv1.ClusterUpdate_CHANGE_TYPE_METADATA
	case oldRecord.GetServer() != newRecord.GetServer(),
		oldRecord.GetUsername() != newRecord.GetUsername(),
		oldRecord.GetContext() != newRecord.GetContext():
		return pbv1.ClusterUpdate_CHANGE_TYPE_CONFIGURATION
	case oldRecord.GetName() != newRecord.GetName(), oldRecord.GetNamespace() != newRecord.GetNamespace():
		return pbv1.ClusterUpdate_CHANGE_TYPE_METADATA
	default:
		return pbv1.ClusterUpdate_CHANGE_TYPE_STATUS_ONLY
	}
}

// translate renders a canonical change for one viewer. ok=false: the viewer
// sees neither side, nothing to send.
func translate(viewer Viewer, c change) (*pbv1.ClusterUpdate, bool) {
	oldSeen, newSeen := sees(viewer, c.old), sees(viewer, c.new)
	switch {
	case !oldSeen && newSeen:
		return &pbv1.ClusterUpdate{Action: pbv1.ClusterUpdate_ADDED, Cluster: c.new}, true
	case oldSeen && !newSeen:
		return &pbv1.ClusterUpdate{Action: pbv1.ClusterUpdate_REMOVED, Cluster: c.old}, true
	case oldSeen && newSeen:
		return &pbv1.ClusterUpdate{Action: pbv1.ClusterUpdate_MODIFIED, Cluster: c.new, ChangeType: c.changeType}, true
	default:
		return nil, false
	}
}
