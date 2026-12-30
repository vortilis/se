// Package groupshash is the one hash of a caller's groups set in VorPilot Server:
// the caller credential's key (informers of the same groups share it), the
// groups_hash GetSession reports (the web client reopens its streams when it
// changes) and the groups hash a kubectl grant records (checked on renewal).
// Its value is persisted in kubectl grants, so it must never change: SHA-256 of
// the sorted groups joined by a NUL byte, hex-encoded.
//
// A leaf package with no project imports.
package groupshash

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

// Hash returns the hash of groups. Order does not matter, nil and empty are
// alike, and groups is not modified.
func Hash(groups []string) string {
	sorted := append([]string(nil), groups...)
	sort.Strings(sorted)
	sum := sha256.Sum256([]byte(strings.Join(sorted, "\x00")))
	return hex.EncodeToString(sum[:])
}
