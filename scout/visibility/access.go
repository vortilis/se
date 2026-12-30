// access.go is whom an administrator keeps out of the hub,
// the "access" section of the policy document:
//
//	"access":{
//	   "blocked": {"a@example.com":{"at":"2026-12-27T00:52:03Z","by":"admin@example.com"}},
//	   "released":{"b@example.com":{"until":"2026-12-27T00:57:03Z","by":"admin@example.com"}}}
//
// "blocked" keeps a user out until an administrator lifts it; "released" is a
// user whose seat was freed, kept out until the time it names. The document is
// what every process of the hub watches — each Scout replica, scout-pf and the
// kube-proxy — so a block acts on all of them and outlives a restart.
//
// Unlike signIn and kubectl the section is read record by record, because here
// a refusal to read opens access instead of closing it: a key under "blocked"
// blocks whatever its value is, unknown fields are ignored on read and kept on
// write. What cannot be read at all (the document, the section or one of its
// two maps is not an object) keeps the last value this process read
// (Store.publishLocked) and logs an error; a process that starts on such a
// document blocks nobody. Nothing is written over it: ErrAccessUnreadable.
//
// Keys are normalized on read (NormalizeSignInUser), so one written by hand in
// another case still blocks.
package visibility

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"
)

const (
	fieldAccess   = "access"
	fieldBlocked  = "blocked"
	fieldReleased = "released"
)

var (
	// ErrAccessUnreadable refuses a write into a section this build cannot
	// read: it would drop the blocks somebody put there.
	ErrAccessUnreadable = errors.New(`the "access" section of the policy document is unreadable`)
	// ErrCallerBlocked refuses a write asked for by an administrator who is
	// blocked in the stored document: of two who block each other, the second
	// is refused.
	ErrCallerBlocked = errors.New("the calling administrator is blocked")
	// ErrInvalidAccessUser is a user name the section does not take.
	ErrInvalidAccessUser = fmt.Errorf("a user name of 1 to %d characters is required", maxSignInUserLength)
)

// Block is one blocked user. At and By are what the record says, zero and
// empty when it does not.
type Block struct {
	User string
	At   time.Time
	By   string
}

// Release is one user whose seat was freed, kept out until Until. By is empty
// when the record does not say.
type Release struct {
	User  string
	Until time.Time
	By    string
}

// access is the parsed section; a nil map is one that could not be read, and
// err says why.
type access struct {
	blocked  map[string]Block
	released map[string]Release
	err      error
}

// wireBlock and wireRelease are the records as this build writes them.
type wireBlock struct {
	At string `json:"at"`
	By string `json:"by,omitempty"`
}

type wireRelease struct {
	Until string `json:"until"`
	By    string `json:"by,omitempty"`
}

// decodeAccess reads the section; absent is "nobody".
func decodeAccess(raw json.RawMessage) access {
	fields, err := accessFields(raw)
	if err != nil {
		return access{err: err}
	}
	var section access
	blocked, blockedErr := accessRecords(fields, fieldBlocked)
	released, releasedErr := accessRecords(fields, fieldReleased)
	section.err = errors.Join(blockedErr, releasedErr)
	if blockedErr == nil {
		section.blocked = make(map[string]Block, len(blocked))
		// Sorted, so that of two spellings of one name the same one is shown.
		for _, key := range sortedKeys(blocked) {
			if user := NormalizeSignInUser(key); user != "" {
				section.blocked[user] = parseBlock(user, blocked[key])
			}
		}
	}
	if releasedErr == nil {
		section.released = make(map[string]Release, len(released))
		for key, record := range released {
			user := NormalizeSignInUser(key)
			release := parseRelease(user, record)
			if user != "" && release.Until.After(section.released[user].Until) {
				section.released[user] = release
			}
		}
	}
	return section
}

// accessFields is the section as an object; an absent one is empty.
func accessFields(raw json.RawMessage) (map[string]json.RawMessage, error) {
	fields, err := rawObject(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAccessUnreadable, err)
	}
	return fields, nil
}

// accessRecords is one of the section's two maps; an absent one is empty.
func accessRecords(fields map[string]json.RawMessage, name string) (map[string]json.RawMessage, error) {
	records, err := rawObject(fields[name])
	if err != nil {
		return nil, fmt.Errorf("%w: %q: %v", ErrAccessUnreadable, name, err)
	}
	return records, nil
}

// rawObject decodes a JSON object, keeping its values raw; nil is empty.
func rawObject(raw json.RawMessage) (map[string]json.RawMessage, error) {
	fields := map[string]json.RawMessage{}
	if raw == nil {
		return fields, nil
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, errors.New("null instead of an object")
	}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	return fields, nil
}

// parseBlock reads what it can of a record: the key alone blocks.
func parseBlock(user string, raw json.RawMessage) Block {
	block := Block{User: user}
	fields, err := rawObject(raw)
	if err != nil {
		return block
	}
	block.At = rawTime(fields["at"])
	_ = json.Unmarshal(fields["by"], &block.By)
	return block
}

// parseRelease reads a hold; its end is zero — no hold — for a record without
// a readable one, which would otherwise never end.
func parseRelease(user string, raw json.RawMessage) Release {
	release := Release{User: user}
	fields, err := rawObject(raw)
	if err != nil {
		return release
	}
	release.Until = rawTime(fields["until"])
	_ = json.Unmarshal(fields["by"], &release.By)
	return release
}

func rawTime(raw json.RawMessage) time.Time {
	var text string
	if json.Unmarshal(raw, &text) != nil {
		return time.Time{}
	}
	at, err := time.Parse(time.RFC3339, text)
	if err != nil {
		return time.Time{}
	}
	return at
}

// keep takes from last what a could not read.
func (a access) keep(last access) access {
	if a.blocked == nil {
		a.blocked = last.blocked
	}
	if a.released == nil {
		a.released = last.released
	}
	return a
}

// Blocked reports whether an administrator blocked user.
func (s *Snapshot) Blocked(user string) bool {
	if s == nil {
		return false
	}
	_, blocked := s.access.blocked[NormalizeSignInUser(user)]
	return blocked
}

// Release is the hold on user, whose seat an administrator freed, while it
// lasts.
func (s *Snapshot) Release(user string, now time.Time) (Release, bool) {
	if s == nil {
		return Release{}, false
	}
	release := s.access.released[NormalizeSignInUser(user)]
	if !now.Before(release.Until) {
		return Release{}, false
	}
	return release, true
}

// Hold is how long after now user, whose seat was freed, is still kept out.
func (s *Snapshot) Hold(user string, now time.Time) time.Duration {
	if release, held := s.Release(user, now); held {
		return release.Until.Sub(now)
	}
	return 0
}

// AccessErr is why the stored section cannot be read, nil when it can. What
// Blocks and Hold say then is the last value this process read, if any.
func (s *Snapshot) AccessErr() error {
	if s == nil {
		return nil
	}
	return s.access.err
}

// Blocks lists the blocked users by name.
func (s *Snapshot) Blocks() []Block {
	if s == nil {
		return nil
	}
	blocks := make([]Block, 0, len(s.access.blocked))
	for _, block := range s.access.blocked {
		blocks = append(blocks, block)
	}
	sort.Slice(blocks, func(i, j int) bool { return blocks[i].User < blocks[j].User })
	return blocks
}

// Releases lists the holds that have not ended at now, by user.
func (s *Snapshot) Releases(now time.Time) []Release {
	if s == nil {
		return nil
	}
	var releases []Release
	for _, release := range s.access.released {
		if now.Before(release.Until) {
			releases = append(releases, release)
		}
	}
	sort.Slice(releases, func(i, j int) bool { return releases[i].User < releases[j].User })
	return releases
}

// Block blocks user from at, asked for by the administrator by, until Unblock.
// A user who is blocked already stays as recorded. The write is not a
// compare-and-swap for the caller: it is repeated on the newest document
// (changeAccess).
func (s *Store) Block(ctx context.Context, user, by string, at time.Time) error {
	return s.changeAccess(ctx, user, by, func(blocked, _ map[string]json.RawMessage, user string) (bool, error) {
		if _, already := recordOf(blocked, user); already {
			return false, nil
		}
		return true, putRecord(blocked, user, wireBlock{At: at.UTC().Format(time.RFC3339), By: NormalizeSignInUser(by)})
	})
}

// Unblock lifts user's block, whatever its record holds; none is not an error.
func (s *Store) Unblock(ctx context.Context, user, by string) error {
	return s.changeAccess(ctx, user, by, func(blocked, _ map[string]json.RawMessage, user string) (bool, error) {
		return dropRecord(blocked, user), nil
	})
}

// Release keeps user, whose seat the administrator by frees, out until until.
func (s *Store) Release(ctx context.Context, user, by string, until time.Time) error {
	return s.changeAccess(ctx, user, by, func(_, released map[string]json.RawMessage, user string) (bool, error) {
		dropRecord(released, user)
		return true, putRecord(released, user, wireRelease{Until: until.UTC().Format(time.RFC3339), By: NormalizeSignInUser(by)})
	})
}

// changeAccess applies change to the section of a fresh document and writes
// it, again from a fresh document when another writer was first, until
// WriteTimeout. change reports whether it changed anything; when it did, the
// holds that have run out go too. Every other section stays byte for byte, and
// so do this one's unknown fields in meaning. On success the current snapshot
// is at least as new as the Secret that was read or written, so the caller can
// act on it; where there was no Secret and nothing to write (an unblock of
// nobody) it stays as it is, and the watch brings the rest.
func (s *Store) changeAccess(ctx context.Context, user, by string, change func(blocked, released map[string]json.RawMessage, user string) (bool, error)) error {
	user = NormalizeSignInUser(user)
	if user == "" || len(user) > maxSignInUserLength {
		return ErrInvalidAccessUser
	}
	ctx, cancel := context.WithTimeout(ctx, s.opts.WriteTimeout)
	defer cancel()

	for attempt := 1; ; attempt++ {
		base, doc, err := s.readFresh(ctx)
		if err != nil {
			return err
		}
		fields, err := accessFields(doc.extra[fieldAccess])
		if err != nil {
			return err
		}
		blocked, err := accessRecords(fields, fieldBlocked)
		if err != nil {
			return err
		}
		released, err := accessRecords(fields, fieldReleased)
		if err != nil {
			return err
		}
		if _, callerBlocked := recordOf(blocked, NormalizeSignInUser(by)); callerBlocked {
			return ErrCallerBlocked
		}
		changed, err := change(blocked, released, user)
		if err != nil {
			return err
		}
		if !changed {
			if base != nil {
				s.applyObserved(base)
			}
			return nil
		}
		dropEndedHolds(released, time.Now())
		if err := putAccess(doc, fields, blocked, released); err != nil {
			return err
		}
		written, err := s.write(ctx, base, doc)
		if err == nil {
			s.applyWritten(written)
			return nil
		}
		if !lostRace(err, base != nil) || ctx.Err() != nil {
			return err
		}
		s.logDebug("cluster visibility: a write of the access section lost a race (attempt %d), retrying", attempt)
	}
}

// putAccess stores the section in doc; one that says nothing is removed.
func putAccess(doc *document, fields, blocked, released map[string]json.RawMessage) error {
	for name, records := range map[string]map[string]json.RawMessage{fieldBlocked: blocked, fieldReleased: released} {
		if len(records) == 0 {
			delete(fields, name)
			continue
		}
		raw, err := json.Marshal(records)
		if err != nil {
			return fmt.Errorf("encode the access section: %w", err)
		}
		fields[name] = raw
	}
	if len(fields) == 0 {
		delete(doc.extra, fieldAccess)
		return nil
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return fmt.Errorf("encode the access section: %w", err)
	}
	doc.extra[fieldAccess] = raw
	return nil
}

// recordOf finds user's record under any spelling of the name.
func recordOf(records map[string]json.RawMessage, user string) (json.RawMessage, bool) {
	if user == "" {
		return nil, false
	}
	for key, record := range records {
		if NormalizeSignInUser(key) == user {
			return record, true
		}
	}
	return nil, false
}

func putRecord(records map[string]json.RawMessage, user string, record any) error {
	raw, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode the access record: %w", err)
	}
	records[user] = raw
	return nil
}

// dropRecord removes every spelling of user and reports whether there was one.
func dropRecord(records map[string]json.RawMessage, user string) bool {
	dropped := false
	for key := range records {
		if NormalizeSignInUser(key) == user {
			delete(records, key)
			dropped = true
		}
	}
	return dropped
}

// dropEndedHolds removes the holds over at now; one without a readable end
// holds nobody and goes too.
func dropEndedHolds(released map[string]json.RawMessage, now time.Time) {
	for key, record := range released {
		if !now.Before(parseRelease(key, record).Until) {
			delete(released, key)
		}
	}
}
