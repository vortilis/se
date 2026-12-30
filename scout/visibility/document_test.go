// document_test.go covers the document codec: readable / unreadable inputs,
// byte-for-byte preservation of untouched entries and unknown fields, entry
// parsing and the MaxDocumentBytes limit.
package visibility

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestDecodeDocument_Readable(t *testing.T) {
	for _, data := range []string{
		"",
		"  \n",
		`{"schemaVersion":1}`,
		`{"schemaVersion":1,"clusters":{}}`,
		`{"clusters":{"a":{"provider":"direct","mode":"admin-only"}},"schemaVersion":1,"future":true}`,
	} {
		if _, err := decodeDocument([]byte(data)); err != nil {
			t.Errorf("decode %q: %v", data, err)
		}
	}
}

func TestDecodeDocument_Unreadable(t *testing.T) {
	for _, data := range []string{
		`{`,
		`null`,
		`[]`,
		`"x"`,
		`{}`,
		`{"schemaVersion":2,"clusters":{}}`,
		`{"schemaVersion":0}`,
		`{"schemaVersion":"1"}`,
		`{"schemaVersion":1.5}`,
		`{"schemaVersion":1,"clusters":null}`,
		`{"schemaVersion":1,"clusters":[]}`,
		`{"schemaVersion":1,"clusters":{"a":}}`,
	} {
		if _, err := decodeDocument([]byte(data)); !errors.Is(err, ErrDocumentUnreadable) {
			t.Errorf("decode %q = %v, want ErrDocumentUnreadable", data, err)
		}
	}
}

// Untouched entries (including invalid / future ones) and unknown top-level
// fields are re-emitted byte for byte.
func TestDocument_PutPreservesNeighborsByteForByte(t *testing.T) {
	invalid := `{ "mode" : "groups",  "groups":[ ] }`
	future := `{"provider":"agent","mode":"groups","groups":["a"],"users":["x"]}`
	unknownTop := `{"nested" : [1, 2,  3]}`
	input := `{"future":` + unknownTop + `, "schemaVersion" : 1, "clusters":{"bad":` + invalid + `,"rc-9":` + future + `}}`

	doc, err := decodeDocument([]byte(input))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	raw, err := encodeEntry(Entry{Provider: ProviderDirect, Policy: Policy{Mode: ModeGroups, Groups: []string{"dev"}}})
	if err != nil {
		t.Fatalf("encodeEntry: %v", err)
	}
	doc.put("prod", raw)
	out, err := doc.encode()
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	for _, fragment := range []string{`"bad":` + invalid, `"rc-9":` + future, `"future":` + unknownTop, `"schemaVersion":1`} {
		if !strings.Contains(string(out), fragment) {
			t.Errorf("encoded document lost %s:\n%s", fragment, out)
		}
	}
	if !json.Valid(out) {
		t.Fatalf("encoded document is not valid JSON: %s", out)
	}
	again, err := decodeDocument(out)
	if err != nil {
		t.Fatalf("re-decode: %v", err)
	}
	if string(again.clusters["prod"]) != `{"provider":"direct","mode":"groups","groups":["dev"]}` {
		t.Errorf("written entry = %s", again.clusters["prod"])
	}
	if string(again.clusters["bad"]) != invalid || string(again.extra["future"]) != unknownTop {
		t.Errorf("round trip changed raw values: bad=%s future=%s", again.clusters["bad"], again.extra["future"])
	}
}

func TestDocument_Remove(t *testing.T) {
	doc, err := decodeDocument([]byte(docWith(`"a":{"x":1},"b":{"provider":"direct","mode":"admin-only"}`)))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !doc.remove("a") || doc.remove("a") {
		t.Fatal("remove must report presence once")
	}
	out, err := doc.encode()
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if want := `{"schemaVersion":1,"clusters":{"b":{"provider":"direct","mode":"admin-only"}}}`; string(out) != want {
		t.Errorf("encode = %s, want %s", out, want)
	}
}

func TestDocument_NewEncodes(t *testing.T) {
	out, err := newDocument().encode()
	if err != nil || string(out) != `{"schemaVersion":1,"clusters":{}}` {
		t.Fatalf("new document = %s, %v", out, err)
	}
}

func TestDocument_SizeLimit(t *testing.T) {
	doc := newDocument()
	base, _ := doc.encode()
	// One entry whose raw value fills the document to exactly the limit.
	overhead := len(`"k":`) + len(`""`)
	fill := MaxDocumentBytes - len(base) - overhead
	doc.put("k", json.RawMessage(`"`+strings.Repeat("a", fill)+`"`))
	out, err := doc.encode()
	if err != nil || len(out) != MaxDocumentBytes {
		t.Fatalf("at the limit: len=%d err=%v", len(out), err)
	}
	doc.put("k", json.RawMessage(`"`+strings.Repeat("a", fill+1)+`"`))
	if _, err := doc.encode(); !errors.Is(err, ErrDocumentTooLarge) {
		t.Fatalf("over the limit: %v", err)
	}
	if MaxDocumentBytes >= 1<<20 {
		t.Fatal("limit must stay under the 1 MiB Secret limit")
	}
}

func TestParseEntry(t *testing.T) {
	tests := []struct {
		raw          string
		wantProvider Provider
		ok           bool
	}{
		{`{"provider":"direct","mode":"admin-only"}`, ProviderDirect, true},
		{`{"provider":"agent","mode":"groups","groups":["a","b"]}`, ProviderAgent, true},
		{`{"provider":"agent","mode":"bogus"}`, ProviderAgent, false},
		{`{"provider":"agent","mode":"admin-only","extra":1}`, ProviderAgent, false},
		{`{"provider":"agent","mode":7}`, ProviderAgent, false},
		{`{"provider":null,"mode":"admin-only"}`, "", false},
		{`[1]`, "", false},
		{`null`, "", false},
	}
	for _, tc := range tests {
		entry, err := parseEntry(json.RawMessage(tc.raw))
		if (err == nil) != tc.ok || entry.Provider != tc.wantProvider {
			t.Errorf("parseEntry(%s) = %+v, %v; want provider %q ok=%t", tc.raw, entry, err, tc.wantProvider, tc.ok)
		}
		if err != nil && !errors.Is(err, ErrInvalidPolicy) {
			t.Errorf("parseEntry(%s) error %v does not wrap ErrInvalidPolicy", tc.raw, err)
		}
	}
}

func TestEncodeEntry_OmitsGroupsOutsideGroupsMode(t *testing.T) {
	raw, err := encodeEntry(Entry{Provider: ProviderAgent, Policy: Policy{Mode: ModeAdminOnly}})
	if err != nil || string(raw) != `{"provider":"agent","mode":"admin-only"}` {
		t.Fatalf("encodeEntry = %s, %v", raw, err)
	}
	if _, err := parseEntry(raw); err != nil {
		t.Fatalf("written entry must parse: %v", err)
	}
}
