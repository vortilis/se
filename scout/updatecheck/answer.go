// answer.go is what the hub takes from the platform's answer. The answer is
// not signed and ends up in front of administrators, so only plain short text
// and links to Vortilis' own pages pass; an announcement that breaks a rule is
// dropped whole, the others stay.
package updatecheck

import (
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"vortilis.com/vorpilot/internal/enterprise/licensing"
)

const (
	maxAnnouncements = 10
	maxTextRunes     = 140
	maxLinkRunes     = 30
)

// Answer is the platform's answer, already checked (parseAnswer).
type Answer struct {
	// Latest is the newest release, X.Y.Z.
	Latest string `json:"latest"`
	// WhatsNew is the page about it; empty without one.
	WhatsNew      string         `json:"whatsNew,omitempty"`
	Announcements []Announcement `json:"announcements,omitempty"`
}

// Announcement is one line for administrators.
type Announcement struct {
	ID        string `json:"id"`
	Text      string `json:"text"`
	Link      *Link  `json:"link,omitempty"`
	Important bool   `json:"important,omitempty"`
	// Until is the last day the line is shown, YYYY-MM-DD in UTC.
	Until string `json:"until"`
	// MinVersion and MaxVersion are the releases it is for, both included;
	// empty: no bound.
	MinVersion string `json:"minVersion,omitempty"`
	MaxVersion string `json:"maxVersion,omitempty"`
}

// Link is an announcement's link.
type Link struct {
	Text string `json:"text"`
	URL  string `json:"url"`
}

var (
	announcementID = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,63}$`)
	releaseShape   = regexp.MustCompile(`^(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})$`)
	// No percent sign and no "..": either could lead out of /vortilis/.
	ownURL = regexp.MustCompile(`^(` + regexp.QuoteMeta(licensing.SiteURL) + `|https://github\.com/vortilis/)[A-Za-z0-9_./#?=&-]{0,200}$`)
)

var errNoRelease = errors.New("the answer names no release")

// parseAnswer reads and checks an answer. One that names no release is not the
// platform's, whatever it is. Each announcement is read on its own, so a field
// of an unexpected type costs that one alone.
func parseAnswer(body []byte) (Answer, error) {
	var raw struct {
		Latest        string            `json:"latest"`
		WhatsNew      string            `json:"whatsNew"`
		Announcements []json.RawMessage `json:"announcements"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return Answer{}, err
	}
	if !releaseShape.MatchString(raw.Latest) {
		return Answer{}, errNoRelease
	}
	answer := Answer{Latest: raw.Latest}
	if ourPage(raw.WhatsNew) {
		answer.WhatsNew = raw.WhatsNew
	}
	for _, item := range raw.Announcements {
		if len(answer.Announcements) == maxAnnouncements {
			break
		}
		var a Announcement
		if json.Unmarshal(item, &a) == nil && a.valid() {
			answer.Announcements = append(answer.Announcements, a)
		}
	}
	return answer, nil
}

func (a Announcement) valid() bool {
	if _, err := time.Parse(time.DateOnly, a.Until); err != nil {
		return false
	}
	if a.Link != nil && (!plainText(a.Link.Text, maxLinkRunes) || !ourPage(a.Link.URL)) {
		return false
	}
	for _, bound := range []string{a.MinVersion, a.MaxVersion} {
		if bound != "" && !releaseShape.MatchString(bound) {
			return false
		}
	}
	return announcementID.MatchString(a.ID) && plainText(a.Text, maxTextRunes)
}

// plainText: one line of printable characters. IsPrint refuses line breaks,
// control characters and the ones that reorder text.
func plainText(s string, limit int) bool {
	return strings.TrimSpace(s) != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= limit &&
		!strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

// ourPage: the address is a page of our website or of our GitHub organization.
func ourPage(address string) bool {
	return ownURL.MatchString(address) && !strings.Contains(address, "..")
}

// lines are the announcements for a hub of version own at now, in the order
// they are to be shown: the important ones, the newer version, the rest.
func (a Answer) lines(own string, now time.Time) []Announcement {
	var important, rest []Announcement
	for _, item := range a.Announcements {
		switch {
		case !item.applies(own, now):
		case item.Important:
			important = append(important, item)
		default:
			rest = append(rest, item)
		}
	}
	if line, ok := a.newVersion(own); ok {
		important = append(important, line)
	}
	return append(important, rest...)
}

// newVersion is the line about a release newer than own, written here: the
// platform says only which release it is.
func (a Answer) newVersion(own string) (Announcement, bool) {
	latest, known := parseRelease(a.Latest)
	mine, ok := parseRelease(own)
	if !known || !ok || !mine.before(latest) {
		return Announcement{}, false
	}
	line := Announcement{ID: "version-" + a.Latest, Text: "VorPilot " + a.Latest + " is available."}
	if a.WhatsNew != "" {
		line.Link = &Link{Text: "What's new", URL: a.WhatsNew}
	}
	return line, true
}

// applies: the announcement has not ended and is for a hub of version own. A
// hub without a release number is in no range.
func (a Announcement) applies(own string, now time.Time) bool {
	if now.UTC().Format(time.DateOnly) > a.Until {
		return false
	}
	if a.MinVersion == "" && a.MaxVersion == "" {
		return true
	}
	mine, ok := parseRelease(own)
	if !ok {
		return false
	}
	if low, bounded := parseRelease(a.MinVersion); bounded && mine.before(low) {
		return false
	}
	high, bounded := parseRelease(a.MaxVersion)
	return !bounded || !high.before(mine)
}

// release is X.Y.Z.
type release [3]int

// parseRelease reads a version's X.Y.Z; what follows it (a build of our own,
// 0.21.0+c1) is ignored. False for a build without a number ("dev").
func parseRelease(version string) (release, bool) {
	if cut := strings.IndexAny(version, "+-"); cut >= 0 {
		version = version[:cut]
	}
	if !releaseShape.MatchString(version) {
		return release{}, false
	}
	var r release
	for i, part := range strings.Split(version, ".") {
		r[i], _ = strconv.Atoi(part) // the shape allows four digits at most
	}
	return r, true
}

func (r release) before(other release) bool {
	for i := range r {
		if r[i] != other[i] {
			return r[i] < other[i]
		}
	}
	return false
}
