package store

import (
	"encoding/hex"
	"errors"
	"regexp"
	"strings"

	"github.com/tobischo/gokeepasslib/v3"
)

// maxReferenceDepth limits how many rounds of nested references are resolved.
const maxReferenceDepth = 10

var standardFields = []struct{ name, key string }{
	{"username", "UserName"},
	{"password", "Password"},
	{"url", "URL"},
	{"notes", "Notes"},
}

// reservedKeys are the string fields of an entry that are not custom fields.
var reservedKeys = map[string]bool{"Title": true, "UserName": true, "Password": true, "URL": true, "Notes": true}

type attachment struct {
	name string
	data []byte
}

type entry struct {
	uuid        string // lower-case hex
	title       string
	fields      map[string]string // username, password, url, notes and the custom fields
	attachments []attachment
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
}

func buildSnapshot(db *gokeepasslib.Database) (*snapshot, error) {
	if len(db.Content.Root.Groups) == 0 {
		return nil, errors.New("the database has no root group")
	}
	s := &snapshot{}
	s.root = s.group(db, &db.Content.Root.Groups[0])
	return s, nil
}

func (s *snapshot) group(db *gokeepasslib.Database, g *gokeepasslib.Group) *group {
	out := &group{name: g.Name}
	for i := range g.Entries {
		e := s.entry(db, &g.Entries[i])
		out.entries = append(out.entries, e)
		s.all = append(s.all, e)
	}
	for i := range g.Groups {
		out.groups = append(out.groups, s.group(db, &g.Groups[i]))
	}
	return out
}

func (s *snapshot) entry(db *gokeepasslib.Database, e *gokeepasslib.Entry) *entry {
	out := &entry{
		uuid:   hex.EncodeToString(e.UUID[:]),
		title:  e.GetTitle(),
		fields: make(map[string]string),
	}
	for _, f := range standardFields {
		out.fields[f.name] = e.GetContent(f.key)
	}
	for _, v := range e.Values {
		if !reservedKeys[v.Key] {
			out.fields[v.Key] = v.Value.Content
		}
	}
	for _, ref := range e.Binaries {
		if bin := db.FindBinary(ref.Value.ID); bin != nil {
			if data, err := bin.GetContentBytes(); err == nil {
				out.attachments = append(out.attachments, attachment{name: ref.Name, data: data})
			}
		}
	}
	return out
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
// like a reference stays as it is.
func (s *snapshot) resolve(value string) (string, error) {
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
			return "", &lookupError{ErrBrokenReference, "broken field reference in " + quote(value)}
		}
		value = next
	}
	if referencePattern.MatchString(value) {
		return "", &lookupError{ErrBrokenReference, "field references nested too deeply in " + quote(value)}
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
		return e.fields["username"], true
	case "P":
		return e.fields["password"], true
	case "A":
		return e.fields["url"], true
	case "N":
		return e.fields["notes"], true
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
