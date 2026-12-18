// Package store gives access to a KeePass database that is reloaded whenever its files change.
package store

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/steadforce/eso-keepass-webhook/internal/filesig"
	"github.com/tobischo/gokeepasslib/v3"
)

// slowLoad is the load time above which a warning is logged: the key derivation is expensive.
var slowLoad = 2 * time.Second

// Options says where the database and its credentials are.
type Options struct {
	Database     string
	Password     string
	PasswordFile string // takes precedence over Password
	Keyfile      string
}

// Value is a field (Text) or an attachment (Data, Binary is true).
type Value struct {
	Text   string
	Data   []byte
	Binary bool
}

// Store is a KeePass database that is reloaded when the database, password or key file changes.
//
// Open fails if the database cannot be loaded. Changes are picked up by Refresh, which Watch calls
// in the background: lookups never wait for a reload, and a reload that fails keeps the previously
// loaded version, so a broken or half-written file never interrupts serving.
type Store struct {
	opts Options
	log  *slog.Logger
	snap atomic.Pointer[snapshot]

	mu  sync.Mutex // serialises Refresh
	sig []filesig.Signature
}

// Open loads the database.
func Open(opts Options, log *slog.Logger) (*Store, error) {
	s := &Store{opts: opts, log: log}
	s.sig = s.signature()
	snap, err := s.load("loaded")
	if err != nil {
		return nil, err
	}
	s.snap.Store(snap)
	return s, nil
}

// Fields returns all fields of the entry at path, for example "Group/Subgroup/Entry".
func (s *Store) Fields(path string) (map[string]string, error) {
	snap := s.snap.Load()
	e, err := snap.find(path)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(e.fields))
	for name, value := range e.fields {
		resolved, err := snap.resolve(value, fieldWhere(name, path))
		if err != nil {
			return nil, err
		}
		out[name] = resolved
	}
	return out, nil
}

// Value returns a field of the entry at path, or one of its attachments by file name.
func (s *Store) Value(path, name string) (Value, error) {
	snap := s.snap.Load()
	e, err := snap.find(path)
	if err != nil {
		return Value{}, err
	}
	var found []Value
	if text, ok := e.fields[name]; ok {
		found = append(found, Value{Text: text})
	}
	for _, a := range e.attachments {
		if a.name == name {
			found = append(found, Value{Data: a.data, Binary: true})
		}
	}
	if err := checkOne(len(found), fmt.Sprintf("field or attachment %s of entry %s", quote(name), quote(path))); err != nil {
		return Value{}, err
	}
	if found[0].Binary {
		return found[0], nil
	}
	text, err := snap.resolve(found[0].Text, fieldWhere(name, path))
	return Value{Text: text}, err
}

func fieldWhere(name, path string) string {
	return fmt.Sprintf("field %s of entry %s", quote(name), quote(path))
}

// Watch calls Refresh every interval until ctx is done.
func (s *Store) Watch(ctx context.Context, interval time.Duration) {
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.Refresh()
			}
		}
	}()
}

// Refresh reloads the database if one of its files changed since the last check.
func (s *Store) Refresh() {
	s.mu.Lock()
	defer s.mu.Unlock()
	sig := s.signature()
	if slices.Equal(sig, s.sig) {
		return
	}
	s.sig = sig
	if slices.ContainsFunc(sig, func(f filesig.Signature) bool { return !f.OK }) {
		s.log.Error("cannot read database files; serving the previously loaded version")
		return
	}
	snap, err := s.load("reloaded")
	if err != nil {
		s.log.Error("cannot reload database; serving the previously loaded version", "error", err)
		return
	}
	s.snap.Store(snap)
}

func (s *Store) signature() []filesig.Signature {
	var sigs []filesig.Signature
	for _, path := range []string{s.opts.Database, s.opts.PasswordFile, s.opts.Keyfile} {
		if path != "" {
			sigs = append(sigs, filesig.Of(path))
		}
	}
	return sigs
}

func (s *Store) load(verb string) (snap *snapshot, err error) {
	defer func() {
		// The library panics on some malformed files; a bad file must not stop the service.
		if r := recover(); r != nil {
			snap, err = nil, fmt.Errorf("cannot read the database: %v", r)
		}
	}()
	password := s.opts.Password
	if s.opts.PasswordFile != "" {
		if password, err = filesig.ReadSecret(s.opts.PasswordFile); err != nil {
			return nil, err
		}
	}
	data, err := os.ReadFile(s.opts.Database)
	if err != nil {
		return nil, err
	}
	if err := checkKDF(data); err != nil {
		return nil, err
	}

	db := gokeepasslib.NewDatabase()
	// The key file is read here and handed over as bytes: the library's own path variants open the file and never close it.
	var keyData []byte
	if s.opts.Keyfile != "" {
		if keyData, err = os.ReadFile(s.opts.Keyfile); err != nil {
			return nil, fmt.Errorf("cannot read the key file: %w", err)
		}
	}
	switch {
	case password != "" && s.opts.Keyfile != "":
		db.Credentials, err = gokeepasslib.NewPasswordAndKeyDataCredentials(password, keyData)
	case s.opts.Keyfile != "":
		db.Credentials, err = gokeepasslib.NewKeyDataCredentials(keyData)
	default:
		db.Credentials = gokeepasslib.NewPasswordCredentials(password)
	}
	if err != nil {
		return nil, fmt.Errorf("cannot read the key file: %w", err)
	}

	start := time.Now()
	if err := gokeepasslib.NewDecoder(bytes.NewReader(data)).Decode(db); err != nil {
		return nil, err
	}
	if err := db.UnlockProtectedEntries(); err != nil {
		return nil, err
	}
	snap, err = buildSnapshot(db)
	if err != nil {
		return nil, err
	}

	if took := time.Since(start); took > slowLoad {
		s.log.Warn(verb+" the database; its key derivation is slow, prefer Argon2 with default settings",
			"path", s.opts.Database, "seconds", took.Round(100*time.Millisecond).Seconds())
	} else {
		s.log.Info(verb+" the database", "path", s.opts.Database, "seconds", took.Round(10*time.Millisecond).Seconds())
	}
	return snap, nil
}
