// document.go is the codec of the policy document stored under DataKey of the
// Secret SecretName:
//
//	{"schemaVersion":1,"clusters":{"<clusterID>":{"provider":"direct","mode":"groups","groups":["a"]}}}
//
// Entries and unknown top-level fields are kept as raw JSON values. A write
// replaces or removes exactly one entry and re-emits every other value byte
// for byte, so an entry this replica cannot read (invalid, or written by a
// newer replica in a future format) survives a neighbor's write. A document
// that does not parse or carries an unknown schemaVersion is never rewritten:
// decodeDocument reports ErrDocumentUnreadable and the writers stop there.
package visibility

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

const (
	// SecretName is the Secret holding the policy document, in the Scout
	// namespace. Scout creates it on the first write; Helm does not own it.
	SecretName = "scout-cluster-visibility"
	// DataKey is the Secret data key of the document.
	DataKey = "policies.json"
	// SchemaVersion is the only document version this build reads or writes.
	SchemaVersion = 1
	// MaxDocumentBytes caps the encoded document: 900 KiB leaves headroom
	// under the 1 MiB Secret size limit for metadata and other data keys.
	MaxDocumentBytes = 900 << 10
)

const (
	fieldSchemaVersion = "schemaVersion"
	fieldClusters      = "clusters"

	entryFieldProvider = "provider"
	entryFieldMode     = "mode"
	entryFieldGroups   = "groups"
)

// document is the decoded top level. Every value is raw and is re-emitted
// verbatim by encode; only clusters[id] values touched by put/remove change.
type document struct {
	schemaVersion json.RawMessage
	clusters      map[string]json.RawMessage
	extra         map[string]json.RawMessage // unknown top-level fields
}

// newDocument is the document of a Secret that does not exist yet (or has no
// DataKey): version 1, no entries.
func newDocument() *document {
	return &document{
		schemaVersion: json.RawMessage(fmt.Sprint(SchemaVersion)),
		clusters:      map[string]json.RawMessage{},
		extra:         map[string]json.RawMessage{},
	}
}

// decodeDocument parses data. Empty data is a fresh document. Anything that is
// not a JSON object with schemaVersion == SchemaVersion and an object (or
// absent) clusters is ErrDocumentUnreadable.
func decodeDocument(data []byte) (*document, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return newDocument(), nil
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDocumentUnreadable, err)
	}
	if top == nil {
		return nil, fmt.Errorf("%w: document is not a JSON object", ErrDocumentUnreadable)
	}
	doc := &document{clusters: map[string]json.RawMessage{}, extra: top}

	rawVersion, ok := top[fieldSchemaVersion]
	if !ok {
		return nil, fmt.Errorf("%w: schemaVersion is missing", ErrDocumentUnreadable)
	}
	var version int64
	if err := json.Unmarshal(rawVersion, &version); err != nil || version != SchemaVersion {
		return nil, fmt.Errorf("%w: unsupported schemaVersion %s", ErrDocumentUnreadable, rawVersion)
	}
	doc.schemaVersion = rawVersion
	delete(top, fieldSchemaVersion)

	if rawClusters, ok := top[fieldClusters]; ok {
		if bytes.Equal(bytes.TrimSpace(rawClusters), []byte("null")) {
			return nil, fmt.Errorf("%w: clusters is null", ErrDocumentUnreadable)
		}
		if err := json.Unmarshal(rawClusters, &doc.clusters); err != nil {
			return nil, fmt.Errorf("%w: clusters: %v", ErrDocumentUnreadable, err)
		}
		delete(top, fieldClusters)
	}
	return doc, nil
}

// put stores raw as the entry of clusterID.
func (d *document) put(clusterID string, raw json.RawMessage) { d.clusters[clusterID] = raw }

// remove drops the entry of clusterID and reports whether there was one.
func (d *document) remove(clusterID string) bool {
	if _, ok := d.clusters[clusterID]; !ok {
		return false
	}
	delete(d.clusters, clusterID)
	return true
}

// encode emits schemaVersion, clusters (sorted ids), then the unknown fields
// (sorted). Values are written verbatim; only object keys are re-encoded.
// A result above MaxDocumentBytes is ErrDocumentTooLarge.
func (d *document) encode() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	writeMember(&buf, fieldSchemaVersion, d.schemaVersion)
	buf.WriteByte(',')
	writeKey(&buf, fieldClusters)
	buf.WriteByte('{')
	for i, id := range sortedKeys(d.clusters) {
		if i > 0 {
			buf.WriteByte(',')
		}
		writeMember(&buf, id, d.clusters[id])
	}
	buf.WriteByte('}')
	for _, name := range sortedKeys(d.extra) {
		buf.WriteByte(',')
		writeMember(&buf, name, d.extra[name])
	}
	buf.WriteByte('}')
	if buf.Len() > MaxDocumentBytes {
		return nil, fmt.Errorf("%w: %d bytes, at most %d allowed", ErrDocumentTooLarge, buf.Len(), MaxDocumentBytes)
	}
	return buf.Bytes(), nil
}

func writeMember(buf *bytes.Buffer, key string, value json.RawMessage) {
	writeKey(buf, key)
	buf.Write(value)
}

func writeKey(buf *bytes.Buffer, key string) {
	encoded, _ := json.Marshal(key) // a Go string always marshals
	buf.Write(encoded)
	buf.WriteByte(':')
}

func sortedKeys(values map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// errUnknownEntryField rejects entry fields this build does not know: a
// future field could narrow visibility, so ignoring it would fail open.
var errUnknownEntryField = errors.New("unknown field")

// wireEntry fixes the field order of a written entry.
type wireEntry struct {
	Provider Provider `json:"provider"`
	Mode     Mode     `json:"mode"`
	Groups   []string `json:"groups,omitempty"`
}

// encodeEntry is the raw form of a validated entry.
func encodeEntry(entry Entry) (json.RawMessage, error) {
	raw, err := json.Marshal(wireEntry{Provider: entry.Provider, Mode: entry.Policy.Mode, Groups: entry.Policy.Groups})
	if err != nil {
		return nil, fmt.Errorf("encode visibility entry: %w", err)
	}
	return raw, nil
}

// parseEntry decodes a raw entry strictly: a JSON object with exactly the
// field names provider / mode / groups (case-sensitive, no unknown fields),
// then the key-shape-independent validation. On failure it still returns
// whatever fields did decode — the provider is what DeleteIf matches on and
// what an admin listing shows for an invalid entry — together with an error
// wrapping ErrInvalidPolicy. The agent-shape rule depends on the key and is
// applied by Snapshot.Effective.
func parseEntry(raw json.RawMessage) (Entry, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return Entry{}, fmt.Errorf("%w: entry is not a JSON object", ErrInvalidPolicy)
	}
	var entry Entry
	var firstErr error
	for _, name := range sortedKeys(fields) {
		var err error
		switch name {
		case entryFieldProvider:
			err = json.Unmarshal(fields[name], &entry.Provider)
		case entryFieldMode:
			err = json.Unmarshal(fields[name], &entry.Policy.Mode)
		case entryFieldGroups:
			err = json.Unmarshal(fields[name], &entry.Policy.Groups)
		default:
			err = errUnknownEntryField
		}
		if err != nil && firstErr == nil {
			firstErr = fmt.Errorf("%w: field %q: %v", ErrInvalidPolicy, name, err)
		}
	}
	if firstErr != nil {
		return entry, firstErr
	}
	// Shape-independent: an agent provider is accepted here and checked
	// against the key's shape when a decision is made.
	return entry, entry.Validate(true)
}
