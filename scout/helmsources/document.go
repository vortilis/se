// Package helmsources is the hub's own list of chart sources, which admins
// edit in the Admins area: it adds to the list the chart's values set
// (SCOUT_HELM_SOURCES) without a redeploy. The list lives in one Secret of
// the hub's namespace, credentials included — a Secret is where Kubernetes
// keeps them, and no other object needs to be named or granted. Every replica
// reads it through the API (store.go); the admin API writes it (store_write.go)
// on whichever replica answers, and the others follow the watch.
//
// document.go is the Secret's content: {"sources":[...]} under DataKey, each
// entry a source with its credentials. A document that does not parse, or
// holds an entry the chart client could not use, is unreadable as a whole:
// the hub then adds no source of its own and writes are refused, so a broken
// list is neither half-applied nor overwritten.
package helmsources

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"vortilis.com/vorpilot/internal/core/helm/sources"
)

const (
	// SecretName is the Secret holding the list in the hub's namespace.
	SecretName = "scout-helm-sources"
	// DataKey is the Secret's data key holding the document.
	DataKey = "sources.json"
	// ArtifactHubKey is the Secret's data key holding the Admins area's
	// Artifact Hub switch ("true" on, anything else off). A key of its own, not
	// a field of the document: a replica of an older release that rewrites the
	// document (DisallowUnknownFields) neither refuses nor drops it.
	ArtifactHubKey = "artifact-hub"
	// Origin marks the list's sources in the chart sources' listing.
	Origin = "admin"
	// MaxSources bounds the list (an API contract: a Secret holds 1 MiB, and
	// every chart lookup asks each source).
	MaxSources = 100
)

var (
	// ErrInvalid is an entry or change the list refuses.
	ErrInvalid = errors.New("invalid chart source")
	// ErrUnreadable is a stored document that does not parse: nothing is
	// written over it.
	ErrUnreadable = errors.New("the stored chart sources list is unreadable")
	// ErrNotFound is a change naming a source the list no longer has.
	ErrNotFound = errors.New("no such chart source")
)

// Entry is one source of the list with its credentials.
type Entry struct {
	Name          string       `json:"name"`
	Kind          sources.Kind `json:"kind"`
	URL           string       `json:"url"`
	AllowInternal bool         `json:"allowInternal,omitempty"`
	Username      string       `json:"username,omitempty"`
	Password      string       `json:"password,omitempty"`
}

// Source is the entry as the chart sources use it.
func (e Entry) Source() sources.Source {
	return sources.Source{
		Name: e.Name, Kind: e.Kind, URL: e.URL, AllowInternal: e.AllowInternal,
		Username: e.Username, Password: e.Password, Origin: Origin,
	}
}

// Validate refuses an entry the chart client could not use, and credentials
// written into its URL: every signed-in user sees the sources' addresses.
func (e Entry) Validate() error {
	source := e.Source()
	if err := source.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if err := source.RefuseURLCredentials(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return nil
}

// document is the Secret's content.
type document struct {
	Sources []Entry `json:"sources"`
}

// decode reads a stored document; empty data is an empty list.
func decode(data []byte) ([]Entry, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	var doc document
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnreadable, err)
	}
	if err := validateList(doc.Sources); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnreadable, err)
	}
	return doc.Sources, nil
}

// encode writes the document of list.
func encode(list []Entry) ([]byte, error) {
	if err := validateList(list); err != nil {
		return nil, err
	}
	return json.Marshal(document{Sources: append([]Entry{}, list...)})
}

// validateList checks every entry, unique names and the size bound.
func validateList(list []Entry) error {
	if len(list) > MaxSources {
		return fmt.Errorf("%w: more than %d sources", ErrInvalid, MaxSources)
	}
	seen := make(map[string]bool, len(list))
	for _, entry := range list {
		if err := entry.Validate(); err != nil {
			return err
		}
		if seen[entry.Name] {
			return fmt.Errorf("%w: %q is listed twice", ErrInvalid, entry.Name)
		}
		seen[entry.Name] = true
	}
	return nil
}

// ErrPasswordStays refuses to carry a stored password to another scheme or
// host (from https to http it would travel in clear).
func ErrPasswordStays(name string) error {
	return fmt.Errorf("%w: source %q moves to another address: enter its password again, or remove it", ErrInvalid, name)
}

// Change adds a source or changes one.
type Change struct {
	// PreviousName is the source being changed; "" adds one.
	PreviousName string
	Entry        Entry
	// SetPassword replaces the stored password with Entry.Password ("" removes
	// it); without it the source keeps the one it has.
	SetPassword bool
}

// apply returns list with change made (list itself is not changed).
func apply(list []Entry, change Change) ([]Entry, error) {
	entry := change.Entry
	entry.Name = strings.TrimSpace(entry.Name)
	entry.URL = strings.TrimSpace(entry.URL)
	entry.Username = strings.TrimSpace(entry.Username)
	if err := entry.Validate(); err != nil {
		return nil, err
	}
	next := make([]Entry, 0, len(list)+1)
	replaced := false
	for _, existing := range list {
		switch {
		case change.PreviousName != "" && existing.Name == change.PreviousName:
			if !change.SetPassword {
				// A password goes only to the scheme and host it was given for.
				if existing.Password != "" && !existing.Source().KeepsPasswordFor(entry.Source()) {
					return nil, ErrPasswordStays(entry.Name)
				}
				entry.Password = existing.Password
			}
			next = append(next, entry)
			replaced = true
			continue
		case existing.Name == entry.Name:
			return nil, fmt.Errorf("%w: a source named %q exists already", ErrInvalid, entry.Name)
		}
		next = append(next, existing)
	}
	if change.PreviousName != "" && !replaced {
		return nil, fmt.Errorf("%w: %q", ErrNotFound, change.PreviousName)
	}
	if !replaced {
		next = append(next, entry)
	}
	if len(next) > MaxSources {
		return nil, fmt.Errorf("%w: more than %d sources", ErrInvalid, MaxSources)
	}
	return next, nil
}

// remove returns list without the source name and whether it had one.
func remove(list []Entry, name string) ([]Entry, bool) {
	next := make([]Entry, 0, len(list))
	found := false
	for _, existing := range list {
		if existing.Name == name {
			found = true
			continue
		}
		next = append(next, existing)
	}
	return next, found
}
