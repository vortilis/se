// registry_source_snapshot_test.go covers the chunked snapshot assembler:
// results only on complete=true, chunk_index continuity from 0, one
// resource_version and one resync flag per snapshot, and every protocol
// violation reported as errRegistryProtocol.
package catalog

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

func addChunk(a *snapshotAssembler, msg *controlv1.WatchRegistrationsResponse) (*assembledSnapshot, error) {
	return a.add(msg.GetResourceVersion(), msg.GetSnapshot())
}

func TestSnapshotAssembler_PublishesOnlyOnComplete(t *testing.T) {
	var a snapshotAssembler
	for i, msg := range []*controlv1.WatchRegistrationsResponse{
		chunk("7", 0, false, false, registration(uuidA, "a", regActive)),
		chunk("7", 1, false, false), // an empty middle chunk is legal
		chunk("7", 2, false, false, registration(uuidB, "b", regActive)),
	} {
		got, err := addChunk(&a, msg)
		require.NoError(t, err, "chunk %d", i)
		require.Nil(t, got, "chunk %d must not publish", i)
		assert.True(t, a.collecting())
		assert.False(t, a.hasSnapshot())
	}
	got, err := addChunk(&a, chunk("7", 3, true, false, registration(uuidC, "c", regPending)))
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, "7", got.resourceVersion)
	assert.Equal(t, uint32(4), got.chunks)
	assert.False(t, got.resync)
	ids := make([]string, 0, len(got.registrations))
	for _, r := range got.registrations {
		ids = append(ids, r.GetClusterId())
	}
	assert.Equal(t, []string{uuidA, uuidB, uuidC}, ids)
	assert.False(t, a.collecting(), "assembler released the collected set")
	assert.True(t, a.hasSnapshot())
	assert.Nil(t, a.registrations)

	// The next (resync) snapshot restarts at chunk 0 with its own revision.
	got, err = addChunk(&a, chunk("9", 0, true, true))
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.True(t, got.resync)
	assert.Empty(t, got.registrations, "an empty complete snapshot is a real, publishable state")
}

func TestSnapshotAssembler_ProtocolViolations(t *testing.T) {
	cases := []struct {
		name  string
		chain []*controlv1.WatchRegistrationsResponse
	}{
		{"first chunk not zero", []*controlv1.WatchRegistrationsResponse{chunk("7", 1, true, false)}},
		{"chunk gap", []*controlv1.WatchRegistrationsResponse{chunk("7", 0, false, false), chunk("7", 2, true, false)}},
		{"chunk repeated", []*controlv1.WatchRegistrationsResponse{chunk("7", 0, false, false), chunk("7", 0, true, false)}},
		{"resource version changes", []*controlv1.WatchRegistrationsResponse{chunk("7", 0, false, false), chunk("8", 1, true, false)}},
		{"resync flag changes", []*controlv1.WatchRegistrationsResponse{chunk("7", 0, false, true), chunk("7", 1, true, false)}},
		{"no resource version", []*controlv1.WatchRegistrationsResponse{chunk("", 0, true, false)}},
		{"chunk index range exhausted", []*controlv1.WatchRegistrationsResponse{chunk("7", math.MaxUint32, false, false)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := snapshotAssembler{}
			if tc.name == "chunk index range exhausted" {
				a = snapshotAssembler{active: true, resourceVersion: "7", nextChunk: math.MaxUint32}
			}
			var err error
			for _, msg := range tc.chain {
				var got *assembledSnapshot
				got, err = addChunk(&a, msg)
				require.Nil(t, got, "a violating chain never yields a snapshot")
				if err != nil {
					break
				}
			}
			require.ErrorIs(t, err, errRegistryProtocol)
		})
	}
}
