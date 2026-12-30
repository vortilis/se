// document_test.go covers the list's document and changes: a stored document
// is read strictly (an unknown field or an unusable entry makes it
// unreadable), a change validates its entry, refuses a taken name, keeps the
// stored password unless told otherwise — but not for another host — renames
// in place, and names a source that is gone as not found.
package helmsources

import (
	"errors"
	"fmt"
	"testing"

	"vortilis.com/vorpilot/internal/core/helm/sources"
)

func entry(name, url string) Entry {
	return Entry{Name: name, Kind: sources.KindHTTP, URL: url}
}

func TestDecodeIsStrict(t *testing.T) {
	if list, err := decode(nil); err != nil || list != nil {
		t.Fatalf("empty: %v %v", list, err)
	}
	good := `{"sources":[{"name":"a","kind":"http","url":"https://a.example.com","password":"p"}]}`
	if list, err := decode([]byte(good)); err != nil || len(list) != 1 || list[0].Password != "p" {
		t.Fatalf("good: %+v %v", list, err)
	}
	for name, text := range map[string]string{
		"not json":      `{`,
		"unknown field": `{"sources":[{"name":"a","kind":"http","url":"https://a.example.com","alowInternal":true}]}`,
		"bad kind":      `{"sources":[{"name":"a","kind":"git","url":"https://a.example.com"}]}`,
		"twice":         `{"sources":[{"name":"a","kind":"http","url":"https://a.example.com"},{"name":"a","kind":"http","url":"https://b.example.com"}]}`,
		"userinfo":      `{"sources":[{"name":"a","kind":"http","url":"https://u:p@a.example.com"}]}`,
	} {
		if _, err := decode([]byte(text)); !errors.Is(err, ErrUnreadable) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestApply(t *testing.T) {
	stored := []Entry{
		{Name: "a", Kind: sources.KindHTTP, URL: "https://a.example.com", Username: "u", Password: "secret"},
		entry("b", "https://b.example.com"),
	}

	next, err := apply(stored, Change{Entry: entry(" c ", " oci://r.example.com/charts ")})
	if err == nil {
		t.Fatalf("an oci URL with kind http accepted: %+v", next)
	}
	next, err = apply(stored, Change{Entry: Entry{Name: " c ", Kind: sources.KindOCI, URL: " oci://r.example.com/charts "}})
	if err != nil || len(next) != 3 || next[2].Name != "c" || next[2].URL != "oci://r.example.com/charts" {
		t.Fatalf("add: %+v %v", next, err)
	}
	if len(stored) != 2 {
		t.Fatal("the stored list was changed")
	}

	if _, err := apply(stored, Change{Entry: entry("b", "https://x.example.com")}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("taken name: %v", err)
	}
	if _, err := apply(stored, Change{PreviousName: "a", Entry: entry("b", "https://x.example.com")}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("rename onto a taken name: %v", err)
	}
	if _, err := apply(stored, Change{PreviousName: "gone", Entry: entry("gone", "https://x.example.com")}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("changing a removed source: %v", err)
	}

	next, err = apply(stored, Change{PreviousName: "a", Entry: Entry{Name: "renamed", Kind: sources.KindHTTP, URL: "https://a.example.com/v2", Username: "u"}})
	if err != nil || next[0].Name != "renamed" || next[0].Password != "secret" || next[0].URL != "https://a.example.com/v2" {
		t.Fatalf("rename keeps the password and the place: %+v %v", next, err)
	}
	if _, err := apply(stored, Change{PreviousName: "a", Entry: Entry{Name: "a", Kind: sources.KindHTTP, URL: "https://elsewhere.example.com"}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("the password followed the source to another host: %v", err)
	}
	if next, err := apply(stored, Change{PreviousName: "a", Entry: Entry{Name: "a", Kind: sources.KindHTTP, URL: "https://elsewhere.example.com", Password: "new"}, SetPassword: true}); err != nil || next[0].Password != "new" {
		t.Fatalf("another host with a new password: %+v %v", next, err)
	}
	next, err = apply(stored, Change{PreviousName: "a", Entry: entry("a", "https://a.example.com"), SetPassword: true})
	if err != nil || next[0].Password != "" {
		t.Fatalf("removing the password: %+v %v", next, err)
	}
}

func TestTheListIsBounded(t *testing.T) {
	list := make([]Entry, 0, MaxSources)
	for i := 0; i < MaxSources; i++ {
		list = append(list, entry(fmt.Sprintf("s%d", i), "https://a.example.com"))
	}
	if _, err := apply(list, Change{Entry: entry("one-more", "https://a.example.com")}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("more than the bound: %v", err)
	}
	if next, found := remove(list, list[3].Name); !found || len(next) != MaxSources-1 {
		t.Fatalf("remove: %d %v", len(next), found)
	}
	if _, found := remove(list, "absent"); found {
		t.Fatal("removing an absent source found one")
	}
}
