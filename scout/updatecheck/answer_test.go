// answer_test.go covers what the hub takes from an answer — plain short text
// and links to Vortilis' own pages, one bad announcement not costing the
// others — and which lines a hub of a given version shows on a given day.
package updatecheck

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/licensing"
)

func day(s string) time.Time {
	at, err := time.Parse(time.DateOnly, s)
	if err != nil {
		panic(err)
	}
	return at
}

func TestParseAnswerDropsWhatBreaksARule(t *testing.T) {
	good := map[string]any{"id": "one", "text": "Plain text.", "until": "2027-03-01"}
	with := func(changes map[string]any) map[string]any {
		out := map[string]any{}
		for _, m := range []map[string]any{good, changes} {
			for k, v := range m {
				out[k] = v
			}
		}
		return out
	}
	link := func(url string) map[string]any {
		return with(map[string]any{"link": map[string]string{"text": "More", "url": url}})
	}
	accepted := map[string]map[string]any{
		"plain":              good,
		"140 characters":     with(map[string]any{"text": strings.Repeat("é", 140)}),
		"our site":           link(licensing.SiteURL + "changelog#v0-22-0"),
		"our GitHub":         link("https://github.com/vortilis/se/releases/tag/v0.22.0"),
		"a range of version": with(map[string]any{"minVersion": "0.21.0", "maxVersion": "0.21.9"}),
	}
	refused := map[string]map[string]any{
		"141 characters":       with(map[string]any{"text": strings.Repeat("é", 141)}),
		"no text":              with(map[string]any{"text": " "}),
		"a line break":         with(map[string]any{"text": "one\ntwo"}),
		"reordered text":       with(map[string]any{"text": "abc\u202Edef"}),
		"text of another type": with(map[string]any{"text": 7}),
		"no id":                with(map[string]any{"id": ""}),
		"a wild id":            with(map[string]any{"id": "../x"}),
		"no end":               with(map[string]any{"until": ""}),
		"no such day":          with(map[string]any{"until": "2027-02-30"}),
		"a bad range":          with(map[string]any{"maxVersion": "latest"}),
		"another site":         link("https://example.com/"),
		"a look-alike":         link("https://vortilis.com.example.com/"),
		"another subdomain":    link("https://example.vortilis.com/"),
		"a user name":          link("https://vortilis.com@example.com/"),
		"a backslash":          link(`https://vortilis.com/\example.com`),
		"another repository":   link("https://github.com/vortilis-se/x"),
		"out of ours":          link("https://github.com/vortilis/../example"),
		"out of ours, coded":   link("https://github.com/vortilis/%2e%2e/example"),
		"no TLS":               link("http://vortilis.com/"),
		"a script":             link("javascript:alert(1)"),
		"a link without text":  with(map[string]any{"link": map[string]string{"url": licensing.SiteURL}}),
	}
	parse := func(items ...map[string]any) []Announcement {
		t.Helper()
		body, err := json.Marshal(map[string]any{"latest": "0.22.0", "announcements": items})
		if err != nil {
			t.Fatal(err)
		}
		answer, err := parseAnswer(body)
		if err != nil || answer.Latest != "0.22.0" {
			t.Fatalf("parseAnswer(%s) = %+v, %v", body, answer, err)
		}
		return answer.Announcements
	}
	for name, item := range accepted {
		if got := parse(item); len(got) != 1 {
			t.Errorf("%s: dropped", name)
		}
	}
	for name, item := range refused {
		if got := parse(item, good); len(got) != 1 || got[0].ID != "one" || got[0].Text != "Plain text." || got[0].Link != nil {
			t.Errorf("%s: %+v; want the good one alone", name, got)
		}
	}
	if got := parse(slices.Repeat([]map[string]any{good}, maxAnnouncements+1)...); len(got) != maxAnnouncements {
		t.Errorf("%d announcements taken, want %d", len(got), maxAnnouncements)
	}
}

func TestParseAnswerReleaseAndPage(t *testing.T) {
	answer, err := parseAnswer([]byte(`{"latest":"0.22.0","whatsNew":"https://example.com/"}`))
	if err != nil || answer.Latest != "0.22.0" || answer.WhatsNew != "" {
		t.Fatalf("= %+v, %v; want the release without the page", answer, err)
	}
	// The last ones are JSON, but somebody else's.
	for _, body := range []string{"", "<html>", "[]", `{"latest":22}`, `{"latest":"0.22.0<b>"}`, "null", "{}", `{"status":"ok"}`} {
		if _, err := parseAnswer([]byte(body)); err == nil {
			t.Errorf("%q was read as an answer", body)
		}
	}
}

func TestLinesByVersionDayAndOrder(t *testing.T) {
	answer := Answer{Latest: "0.22.0", WhatsNew: "https://vortilis.com/changelog", Announcements: []Announcement{
		{ID: "plain", Text: "p", Until: "2027-03-01"},
		{ID: "old-hubs", Text: "o", Until: "2027-03-01", MaxVersion: "0.21.9"},
		{ID: "urgent", Text: "u", Until: "2027-03-01", Important: true, MinVersion: "0.21.0", MaxVersion: "0.22.0"},
		{ID: "over", Text: "x", Until: "2027-02-27"},
	}}
	cases := []struct {
		version string
		at      time.Time
		want    []string
	}{
		{"0.21.0", day("2027-02-28"), []string{"urgent", "version-0.22.0", "plain", "old-hubs"}},
		{"0.21.10", day("2027-02-28"), []string{"urgent", "version-0.22.0", "plain"}},
		{"0.20.0+build.1", day("2027-02-28"), []string{"version-0.22.0", "plain", "old-hubs"}},
		{"0.22.0", day("2027-02-28"), []string{"urgent", "plain"}},
		{"0.22.0-rc.1", day("2027-02-28"), []string{"urgent", "plain"}},
		{"1.0.0", day("2027-02-28"), []string{"plain"}},
		{"dev", day("2027-02-28"), []string{"plain"}},
		{"0.22.0", day("2027-03-01").Add(24*time.Hour - time.Second), []string{"urgent", "plain"}},
		{"0.21.0", day("2027-03-02"), []string{"version-0.22.0"}},
	}
	for _, tc := range cases {
		var got []string
		for _, line := range answer.lines(tc.version, tc.at) {
			got = append(got, line.ID)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s at %s: %v, want %v", tc.version, tc.at, got, tc.want)
		}
	}

	line, ok := answer.newVersion("0.21.0")
	if !ok || line.Text != "VorPilot 0.22.0 is available." || line.Link == nil || *line.Link != (Link{"What's new", "https://vortilis.com/changelog"}) || line.Important {
		t.Fatalf("the new version's line = %+v, %v", line, ok)
	}
	if line, _ = (Answer{Latest: "0.22.0"}).newVersion("0.21.0"); line.Link != nil {
		t.Fatalf("a link without a page: %+v", line.Link)
	}
}
