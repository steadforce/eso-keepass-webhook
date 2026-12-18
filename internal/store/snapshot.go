package store

import (
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/tobischo/gokeepasslib/v3"
)

// maxReferenceDepth limits how many rounds of nested references are resolved.
const maxReferenceDepth = 10

// reservedKeys are the string fields of an entry that are not custom fields.
var reservedKeys = map[string]bool{"Title": true, "UserName": true, "Password": true, "URL": true, "Notes": true}

type attachment struct {
	name string
	data []byte
}

type entry struct {
	uuid  string // lower-case hex
	title string
	// The standard fields as KeePass stores them: references read these, even when a custom field
	// has the same name as a key of fields.
	username, password, url, notes string
	fields                         map[string]string // username, password, url, notes and the custom fields
	attachments                    []attachment
}

type group struct {
	name    string
	groups  []*group
	entries []*entry
}

// snapshot is an immutable copy of a database, so lookups never touch the KeePass library.
type snapshot struct {
	root *group
	all  []*entry // every entry in document order, for references

	// Decoded attachments by binary ID while the snapshot is built. KeePass stores a binary once and
	// lets any number of entries reference it, so the bytes are shared between those entries.
	binaries map[int][]byte
}

func buildSnapshot(db *gokeepasslib.Database) (*snapshot, error) {
	if len(db.Content.Root.Groups) == 0 {
		return nil, errors.New("the database has no root group")
	}
	s := &snapshot{binaries: make(map[int][]byte)}
	root, err := s.group(db, &db.Content.Root.Groups[0])
	if err != nil {
		return nil, err
	}
	s.root = root
	s.binaries = nil // only needed while building
	return s, nil
}

func (s *snapshot) group(db *gokeepasslib.Database, g *gokeepasslib.Group) (*group, error) {
	out := &group{name: g.Name}
	for i := range g.Entries {
		e, err := s.entry(db, &g.Entries[i])
		if err != nil {
			return nil, err
		}
		out.entries = append(out.entries, e)
		s.all = append(s.all, e)
	}
	for i := range g.Groups {
		sub, err := s.group(db, &g.Groups[i])
		if err != nil {
			return nil, err
		}
		out.groups = append(out.groups, sub)
	}
	return out, nil
}

// entry copies an entry. An attachment that cannot be read fails the whole load: leaving it out
// would make a lookup answer 404, which ESO takes as "secret deleted", so the previous version stays.
func (s *snapshot) entry(db *gokeepasslib.Database, e *gokeepasslib.Entry) (*entry, error) {
	out := &entry{
		uuid:     hex.EncodeToString(e.UUID[:]),
		title:    e.GetTitle(),
		username: e.GetContent("UserName"),
		password: e.GetContent("Password"),
		url:      e.GetContent("URL"),
		notes:    e.GetContent("Notes"),
		fields:   make(map[string]string),
	}
	out.fields["username"], out.fields["password"], out.fields["url"], out.fields["notes"] = out.username, out.password, out.url, out.notes
	for _, v := range e.Values {
		if !reservedKeys[v.Key] {
			out.fields[v.Key] = v.Value.Content
		}
	}
	for _, ref := range e.Binaries {
		bin := db.FindBinary(ref.Value.ID)
		if bin == nil {
			return nil, fmt.Errorf("attachment %s of entry %s refers to a missing binary", quote(ref.Name), quote(out.title))
		}
		data, ok := s.binaries[ref.Value.ID]
		if !ok {
			var err error
			if data, err = binaryContent(db, bin); err != nil {
				return nil, fmt.Errorf("cannot read attachment %s of entry %s: %w", quote(ref.Name), quote(out.title), err)
			}
			s.binaries[ref.Value.ID] = data
		}
		out.attachments = append(out.attachments, attachment{name: ref.Name, data: data})
	}
	return out, nil
}

// binaryContent returns the bytes of an attachment. KDBX 4 stores them as they are. Only KDBX 3.1
// stores them base64-encoded (and optionally compressed), which GetContentBytes undoes: it tries
// base64 first for every version, so it would change a KDBX 4 attachment that happens to be valid
// base64, for example the text "YWJj".
func binaryContent(db *gokeepasslib.Database, bin *gokeepasslib.Binary) ([]byte, error) {
	if db.Header.IsKdbx4() {
		return slices.Clone(bin.Content), nil
	}
	return bin.GetContentBytes()
}

// find returns the entry at path ("Group/Subgroup/Title"). Leading and trailing slashes are ignored.
func (s *snapshot) find(path string) (*entry, error) {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	title := parts[len(parts)-1]
	g := s.root
	for _, name := range parts[:len(parts)-1] {
		var next []*group
		for _, sub := range g.groups {
			if sub.name == name {
				next = append(next, sub)
			}
		}
		if err := checkOne(len(next), "group "+quote(name)); err != nil {
			return nil, err
		}
		g = next[0]
	}
	var found []*entry
	for _, e := range g.entries {
		if e.title == title {
			found = append(found, e)
		}
	}
	if err := checkOne(len(found), "entry "+quote(path)); err != nil {
		return nil, err
	}
	return found[0], nil
}

func quote(s string) string { return "'" + s + "'" }

func checkOne(n int, what string) error {
	switch {
	case n == 0:
		return &lookupError{ErrNotFound, what + " not found"}
	case n > 1:
		return &lookupError{ErrAmbiguous, what + " is not unique"}
	}
	return nil
}

var referencePattern = regexp.MustCompile(`\{REF:([TUPANI])@([TUPANI]):([^}]+)\}`)

// resolve replaces KeePass field references like {REF:P@I:<uuid>} with their values, like
// KeePass does: the first entry whose field equals the search value wins. Text that only looks
// like a reference stays as it is. where names the field for error messages: an error never
// contains the text itself, because the text may be a password and errors end up in logs.
func (s *snapshot) resolve(value, where string) (string, error) {
	for range maxReferenceDepth {
		if !referencePattern.MatchString(value) {
			return value, nil
		}
		broken := false
		next := referencePattern.ReplaceAllStringFunc(value, func(ref string) string {
			m := referencePattern.FindStringSubmatch(ref)
			target := s.search(m[2], m[3])
			if target == nil {
				broken = true
				return ref
			}
			resolved, ok := target.attribute(m[1])
			if !ok {
				broken = true
				return ref
			}
			return resolved
		})
		if broken {
			return "", &lookupError{ErrBrokenReference, "broken field reference in " + where}
		}
		value = next
	}
	if referencePattern.MatchString(value) {
		return "", &lookupError{ErrBrokenReference, "field references nested too deeply in " + where}
	}
	return value, nil
}

// search finds the first entry whose attribute equals the search value.
func (s *snapshot) search(by, value string) *entry {
	if by == "I" {
		want, ok := parseUUID(value)
		if !ok {
			return nil
		}
		for _, e := range s.all {
			if e.uuid == want {
				return e
			}
		}
		return nil
	}
	for _, e := range s.all {
		if got, _ := e.attribute(by); got == value {
			return e
		}
	}
	return nil
}

// attribute returns the title or a standard field by its KeePass reference letter.
func (e *entry) attribute(letter string) (string, bool) {
	switch letter {
	case "T":
		return e.title, true
	case "U":
		return e.username, true
	case "P":
		return e.password, true
	case "A":
		return e.url, true
	case "N":
		return e.notes, true
	}
	return "", false // "I": a UUID is not text that can replace a reference
}

// parseUUID accepts a UUID as 32 hex digits, with or without dashes and braces.
func parseUUID(s string) (string, bool) {
	s = strings.ToLower(strings.NewReplacer("-", "", "{", "", "}", "").Replace(s))
	if len(s) != 32 {
		return "", false
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", false
	}
	return s, true
}

var (
	// ErrNotFound means the entry, group, field or attachment does not exist.
	ErrNotFound = errors.New("not found")
	// ErrAmbiguous means more than one entry, group, field or attachment matches.
	ErrAmbiguous = errors.New("not unique")
	// ErrBrokenReference means a field reference cannot be resolved.
	ErrBrokenReference = errors.New("broken field reference")
)

type lookupError struct {
	kind error
	msg  string
}

func (e *lookupError) Error() string        { return e.msg }
func (e *lookupError) Is(target error) bool { return target == e.kind }
