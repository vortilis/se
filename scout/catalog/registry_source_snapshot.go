// registry_source_snapshot.go assembles the chunked WatchRegistrations
// snapshot.
//
// Wire contract (registry/service.go sendSnapshot): a snapshot is one
// or more RegistrationSnapshot messages that share one non-empty
// resource_version and one resync flag, carry chunk_index 0, 1, 2, … without
// gaps, and end with complete=true on the last chunk. Every snapshot — the
// initial one (resync=false) and every in-stream relist after an expired
// revision (resync=true) — restarts chunk_index at 0.
//
// The assembler returns the collected registrations ONLY on the complete chunk,
// so a partial snapshot is never published. Any deviation is a protocol
// violation (errRegistryProtocol): the caller abandons the stream and reopens
// it, which yields a fresh full snapshot — never a partial or stitched one.
package catalog

import (
	"errors"
	"fmt"
	"math"

	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

// errRegistryProtocol marks a gateway message that breaks the watch contract.
var errRegistryProtocol = errors.New("registry watch protocol violation")

// snapshotAssembler collects the chunks of one stream. One per stream; owned by
// the Run goroutine.
type snapshotAssembler struct {
	active          bool // a snapshot is being collected
	resourceVersion string
	resync          bool
	nextChunk       uint32
	registrations   []*controlv1.RemoteClusterRegistration
	published       bool // at least one complete snapshot was assembled
}

// collecting reports whether a snapshot is partially assembled.
func (a *snapshotAssembler) collecting() bool { return a.active }

// hasSnapshot reports whether the stream already delivered a complete snapshot
// (changes are only meaningful relative to one).
func (a *snapshotAssembler) hasSnapshot() bool { return a.published }

// assembledSnapshot is one complete snapshot.
type assembledSnapshot struct {
	registrations   []*controlv1.RemoteClusterRegistration
	resourceVersion string
	resync          bool
	chunks          uint32
}

// add consumes one snapshot chunk. It returns the complete snapshot on the
// final chunk and nil before it; the assembler then drops its references so
// the set is owned by the caller alone. A non-nil error leaves the assembler
// unusable: the caller abandons the stream.
func (a *snapshotAssembler) add(resourceVersion string, chunk *controlv1.RegistrationSnapshot) (*assembledSnapshot, error) {
	index := chunk.GetChunkIndex()
	if resourceVersion == "" {
		return nil, fmt.Errorf("%w: snapshot chunk %d without resource version", errRegistryProtocol, index)
	}
	if !a.active {
		if index != 0 {
			return nil, fmt.Errorf("%w: snapshot starts at chunk %d, want 0", errRegistryProtocol, index)
		}
		a.active, a.resourceVersion, a.resync, a.nextChunk = true, resourceVersion, chunk.GetResync(), 0
	}
	switch {
	case index != a.nextChunk:
		return nil, fmt.Errorf("%w: snapshot chunk %d, want %d", errRegistryProtocol, index, a.nextChunk)
	case resourceVersion != a.resourceVersion:
		return nil, fmt.Errorf("%w: snapshot chunk %d resource version %q differs from %q",
			errRegistryProtocol, index, resourceVersion, a.resourceVersion)
	case chunk.GetResync() != a.resync:
		return nil, fmt.Errorf("%w: snapshot chunk %d changes the resync flag", errRegistryProtocol, index)
	case !chunk.GetComplete() && index == math.MaxUint32:
		return nil, fmt.Errorf("%w: snapshot exceeds the chunk index range", errRegistryProtocol)
	}
	a.registrations = append(a.registrations, chunk.GetRegistrations()...)
	if !chunk.GetComplete() {
		a.nextChunk++
		return nil, nil
	}
	snapshot := &assembledSnapshot{
		registrations:   a.registrations,
		resourceVersion: a.resourceVersion,
		resync:          a.resync,
		chunks:          index + 1,
	}
	*a = snapshotAssembler{published: true}
	return snapshot, nil
}
