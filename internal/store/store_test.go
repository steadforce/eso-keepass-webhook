package store

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/tobischo/gokeepasslib/v3"
)

const password = "test-password"

var cert = []byte("\x30\x82\x01\x0a\xff binary certificate")

// testdata/generate.py writes the databases with pykeepass, an independent KeePass implementation.
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func copyFixture(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.kdbx")
	if err := os.WriteFile(path, fixture(t, name), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// replace saves atomically like a Kubernetes Secret update, so the inode changes.
func replace(t *testing.T, path string, data []byte) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func logger() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})), &buf
}

func openMain(t *testing.T) (*Store, string) {
	t.Helper()
	path := copyFixture(t, "main.kdbx")
	log, _ := logger()
	s, err := Open(Options{Database: path, Password: password}, log)
	if err != nil {
		t.Fatal(err)
	}
	return s, path
}

func TestFieldsReturnsStandardAndCustomFields(t *testing.T) {
	s, _ := openMain(t)
	got, err := s.Fields("apps/postgres/admin")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"username": "pgadmin", "password": "pg-pass", "url": "postgres://db", "notes": "", "API KEY": "abc 123"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("field %q = %q, want %q", k, got[k], v)
		}
	}
}

func TestFieldsEntryInRootGroup(t *testing.T) {
	s, _ := openMain(t)
	for _, path := range []string{"top", "/top/"} {
		got, err := s.Fields(path)
		if err != nil || got["password"] != "top-pass" {
			t.Errorf("Fields(%q) = %v, %v", path, got, err)
		}
	}
}

func TestLookupErrors(t *testing.T) {
	s, _ := openMain(t)
	tests := []struct {
		name string
		call func() error
		want error
	}{
		{"missing entry", func() error { _, err := s.Fields("missing"); return err }, ErrNotFound},
		{"missing entry in group", func() error { _, err := s.Fields("apps/missing"); return err }, ErrNotFound},
		{"missing group", func() error { _, err := s.Fields("nope/admin"); return err }, ErrNotFound},
		{"entry only in a group", func() error { _, err := s.Fields("admin"); return err }, ErrNotFound},
		{"empty group name", func() error { _, err := s.Fields("apps//admin"); return err }, ErrNotFound},
		{"duplicate entry", func() error { _, err := s.Fields("apps/twice"); return err }, ErrAmbiguous},
		{"duplicate group", func() error { _, err := s.Fields("same/anything"); return err }, ErrAmbiguous},
		{"missing field", func() error { _, err := s.Value("apps/postgres/admin", "missing"); return err }, ErrNotFound},
		{"field and attachment of the same name", func() error { _, err := s.Value("apps/clash", "config"); return err }, ErrAmbiguous},
		{"broken reference in a field", func() error { _, err := s.Value("apps/postgres/broken", "password"); return err }, ErrBrokenReference},
		{"broken reference in all fields", func() error { _, err := s.Fields("apps/postgres/broken"); return err }, ErrBrokenReference},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.call(); !errors.Is(err, tt.want) {
				t.Errorf("error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestValueReturnsFieldOrAttachment(t *testing.T) {
	s, _ := openMain(t)
	v, err := s.Value("apps/postgres/admin", "API KEY")
	if err != nil || v.Binary || v.Text != "abc 123" {
		t.Errorf("field = %+v, %v", v, err)
	}
	v, err = s.Value("apps/postgres/admin", "tls.crt")
	if err != nil || !v.Binary || !bytes.Equal(v.Data, cert) {
		t.Errorf("attachment = %+v, %v", v, err)
	}
}

func TestResolvesFieldReferences(t *testing.T) {
	s, _ := openMain(t)
	clone, err := s.Fields("apps/postgres/clone")
	if err != nil {
		t.Fatal(err)
	}
	if clone["username"] != "pgadmin" || clone["password"] != "pg-pass" {
		t.Errorf("clone = %v", clone)
	}
	if clone["notes"] != "literal {REF:not a reference}" {
		t.Errorf("text that only looks like a reference changed: %q", clone["notes"])
	}
	if v, err := s.Value("apps/postgres/chained", "password"); err != nil || v.Text != "pg-pass" {
		t.Errorf("chained reference = %+v, %v", v, err)
	}
	byTitle, err := s.Fields("apps/postgres/by-title")
	if err != nil || byTitle["username"] != "pgadmin" || byTitle["password"] != "pg-pass" {
		t.Errorf("reference by title = %v, %v", byTitle, err)
	}
}

func TestBrokenReferenceLeavesOtherFieldsServed(t *testing.T) {
	s, _ := openMain(t)
	if v, err := s.Value("apps/postgres/broken", "username"); err != nil || v.Text != "b" {
		t.Errorf("username = %+v, %v", v, err)
	}
}

func TestReferenceLoopIsBroken(t *testing.T) {
	a := &entry{uuid: "aa", title: "a", password: "{REF:P@T:b}"}
	b := &entry{uuid: "bb", title: "b", password: "{REF:P@T:a}"}
	snap := &snapshot{all: []*entry{a, b}}
	if _, err := snap.resolve(a.password, "field 'password' of entry 'a'"); !errors.Is(err, ErrBrokenReference) {
		t.Errorf("error = %v, want %v", err, ErrBrokenReference)
	}
}

func TestOpenFailsWithWrongPassword(t *testing.T) {
	log, _ := logger()
	if _, err := Open(Options{Database: copyFixture(t, "main.kdbx"), Password: "wrong"}, log); err == nil {
		t.Fatal("opened with the wrong password")
	}
}

// The databases are written by KeePassXC (created in its GUI, see testdata/generate.py): the service has to read what
// another program wrote, for every cipher and key derivation function of KDBX 4.
func TestOpenReadsEveryCipherAndKeyDerivation(t *testing.T) {
	cases := []struct {
		file, password string
		custom         string
		attachment     string
	}{
		{"argon2id.kdbx", "pass", "", ""},
		{"twofish.kdbx", "twofish-pass", "twofish-secret", "twofish attachment"},
		{"chacha20.kdbx", "chacha20-pass", "chacha20-secret", "chacha20 attachment"},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			log, _ := logger()
			s, err := Open(Options{Database: copyFixture(t, c.file), Password: password}, log)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if got, err := s.Value("entry", "password"); err != nil || got.Text != c.password {
				t.Errorf("password = %q, %v; want %q", got.Text, err, c.password)
			}
			if c.custom == "" {
				return
			}
			if got, err := s.Value("entry", "secret"); err != nil || got.Text != c.custom {
				t.Errorf("protected field = %q, %v; want %q", got.Text, err, c.custom)
			}
			if got, err := s.Value("entry", "note.txt"); err != nil || !got.Binary || string(got.Data) != c.attachment {
				t.Errorf("attachment = %q, %v; want %q", got.Data, err, c.attachment)
			}
		})
	}
}

// keepassxc31.kdbx is written by keepassxc-cli (testdata/generate-keepassxc.sh), keepassxc4.kdbx is the same database
// saved as KDBX 4 in the KeePassXC GUI and keepassxc41.kdbx is derived from it as KDBX 4.1
// (testdata/derive-keepassxc41.sh). KDBX 3.1 stores attachments base64-encoded and compressed, KDBX 4 and 4.1 store
// them as they are: all three have to give the same fields and attachments.
func TestOpenReadsTheSameKeePassXCDatabaseAsKDBX31KDBX4AndKDBX41(t *testing.T) {
	for _, name := range []string{"keepassxc31.kdbx", "keepassxc4.kdbx", "keepassxc41.kdbx"} {
		t.Run(name, func(t *testing.T) {
			log, _ := logger()
			s, err := Open(Options{Database: copyFixture(t, name), Password: password}, log)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			fields, err := s.Fields("entry")
			want := map[string]string{"username": "kx-user", "password": "kx-pass", "url": "https://kx.example", "notes": "kx notes"}
			if err != nil || !maps.Equal(fields, want) {
				t.Errorf("fields = %v, %v; want %v", fields, err, want)
			}
			blob := bytes.Repeat([]byte("\x00\xff binary \x01"), 300)
			if v, err := s.Value("entry", "blob.bin"); err != nil || !v.Binary || !bytes.Equal(v.Data, blob) {
				t.Errorf("blob.bin = %d bytes, binary %v, %v; want %d bytes", len(v.Data), v.Binary, err, len(blob))
			}
			// Valid base64 as text: KDBX 3.1 encodes it once more, and only that layer is removed.
			if v, err := s.Value("entry", "b64.txt"); err != nil || string(v.Data) != "YWJj" {
				t.Errorf("b64.txt = %q, %v; want YWJj", v.Data, err)
			}
		})
	}
}

func TestOpenRefusesAnUnknownKeyDerivationFunction(t *testing.T) {
	log, _ := logger()
	_, err := Open(Options{Database: copyFixture(t, "unknown-kdf.kdbx"), Password: password}, log)
	// The sentinel of the library, so that a corrupt header or a recovered decoder panic does not pass as well.
	if !errors.Is(err, gokeepasslib.ErrUnsupportedKdf) {
		t.Fatalf("error = %v, want gokeepasslib.ErrUnsupportedKdf", err)
	}
	if strings.Contains(strings.ToLower(err.Error()), "wrong password") {
		t.Errorf("error = %v, an unknown key derivation function must not look like a wrong password", err)
	}
}

func TestPasswordFileAndKeyfile(t *testing.T) {
	dir := t.TempDir()
	passwordFile := filepath.Join(dir, "password")
	if err := os.WriteFile(passwordFile, []byte("file-password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	keyfile := filepath.Join(dir, "keyfile")
	if err := os.WriteFile(keyfile, fixture(t, "keyed.key"), 0o600); err != nil {
		t.Fatal(err)
	}
	database := filepath.Join(dir, "keyed.kdbx")
	if err := os.WriteFile(database, fixture(t, "keyed.kdbx"), 0o600); err != nil {
		t.Fatal(err)
	}
	log, _ := logger()
	s, err := Open(Options{Database: database, PasswordFile: passwordFile, Keyfile: keyfile}, log)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.Fields("entry"); err != nil || got["password"] != "pass" {
		t.Errorf("Fields = %v, %v", got, err)
	}
}

func TestKeyfileOnly(t *testing.T) {
	dir := t.TempDir()
	keyfile := filepath.Join(dir, "keyfile")
	if err := os.WriteFile(keyfile, fixture(t, "keyed.key"), 0o600); err != nil {
		t.Fatal(err)
	}
	database := filepath.Join(dir, "keyonly.kdbx")
	if err := os.WriteFile(database, fixture(t, "keyonly.kdbx"), 0o600); err != nil {
		t.Fatal(err)
	}
	log, _ := logger()
	s, err := Open(Options{Database: database, Keyfile: keyfile}, log)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.Fields("entry"); err != nil || got["password"] != "key-only-pass" {
		t.Errorf("Fields = %v, %v", got, err)
	}
}

func TestRefreshReloadsChangedDatabase(t *testing.T) {
	s, path := openMain(t)
	replace(t, path, fixture(t, "main-with-new.kdbx"))

	// Lookups never reload: the change shows up once Refresh has run.
	if _, err := s.Fields("new"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the change was visible before Refresh: %v", err)
	}
	s.Refresh()
	if got, err := s.Fields("new"); err != nil || got["password"] != "new-pass" {
		t.Errorf("Fields = %v, %v", got, err)
	}
}

func TestKeepsServingWhenReloadFails(t *testing.T) {
	log, logs := logger()
	path := copyFixture(t, "main.kdbx")
	s, err := Open(Options{Database: path, Password: password}, log)
	if err != nil {
		t.Fatal(err)
	}
	serving := func() {
		t.Helper()
		if got, err := s.Fields("top"); err != nil || got["password"] != "top-pass" {
			t.Fatalf("not serving the previous version: %v, %v", got, err)
		}
	}

	replace(t, path, []byte("not a database"))
	s.Refresh()
	if !strings.Contains(logs.String(), "cannot reload database") {
		t.Errorf("no log about the failed reload: %s", logs)
	}
	serving()

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	s.Refresh()
	if !strings.Contains(logs.String(), "cannot read database files") {
		t.Errorf("no log about the unreadable file: %s", logs)
	}
	serving()

	// A later, valid version is picked up again.
	replace(t, path, fixture(t, "main-with-after-fix.kdbx"))
	s.Refresh()
	if got, err := s.Fields("after-fix"); err != nil || got["password"] != "new-pass" {
		t.Errorf("Fields = %v, %v", got, err)
	}
}

func TestWatchReloadsInTheBackground(t *testing.T) {
	s, path := openMain(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.Watch(ctx, 50*time.Millisecond)
	replace(t, path, fixture(t, "main-with-new.kdbx"))

	deadline := time.Now().Add(10 * time.Second)
	for {
		if got, err := s.Fields("new"); err == nil {
			if got["password"] != "new-pass" {
				t.Fatalf("password = %q", got["password"])
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the change was not picked up")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestLogsLoadTimeAndWarnsWhenSlow(t *testing.T) {
	path := copyFixture(t, "main.kdbx")
	log, logs := logger()
	if _, err := Open(Options{Database: path, Password: password}, log); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "loaded the database") || strings.Contains(logs.String(), "level=WARN") {
		t.Errorf("logs: %s", logs)
	}

	old := slowLoad
	slowLoad = 0
	t.Cleanup(func() { slowLoad = old })
	log, logs = logger()
	if _, err := Open(Options{Database: path, Password: password}, log); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "key derivation is slow") {
		t.Errorf("no warning for a slow load: %s", logs)
	}
}

func TestCustomFieldNamedLikeAStandardFieldOnlyChangesTheAPI(t *testing.T) {
	s, _ := openMain(t)
	// The API returns the custom field, as the Python service did ...
	got, err := s.Fields("apps/shadow")
	if err != nil || got["password"] != "custom-pw" || got["username"] != "su" {
		t.Errorf("Fields = %v, %v", got, err)
	}
	// ... but references read the standard field.
	ref, err := s.Fields("apps/shadow-ref")
	if err != nil || ref["username"] != "su" || ref["password"] != "std-pw" {
		t.Errorf("reference = %v, %v", ref, err)
	}
}

func TestKDBX4AttachmentsThatLookLikeBase64AreReturnedAsStored(t *testing.T) {
	s, _ := openMain(t)
	for name, want := range map[string]string{"plain.txt": "YWJj", "padded.txt": "YWJjZA=="} {
		v, err := s.Value("apps/text", name)
		if err != nil || !v.Binary || string(v.Data) != want {
			t.Errorf("%s = %q, %v; want %q", name, v.Data, err, want)
		}
	}
}

// writeWithLibrary writes a database with gokeepasslib itself, with cheap key derivation settings.
func writeWithLibrary(t *testing.T, kdbx3 bool, content []byte, referenceID int, entries ...string) string {
	t.Helper()
	var db *gokeepasslib.Database
	if kdbx3 {
		db = gokeepasslib.NewDatabase(gokeepasslib.WithDatabaseKDBXVersion3())
	} else {
		db = gokeepasslib.NewDatabase(gokeepasslib.WithDatabaseKDBXVersion40())
		db.Header.FileHeaders.KdfParameters.Memory = 8 * 1024 * 1024
		db.Header.FileHeaders.KdfParameters.Iterations = 2
	}
	db.Credentials = gokeepasslib.NewPasswordCredentials(password)

	if len(entries) == 0 {
		entries = []string{"entry"}
	}
	binary := db.AddBinary(content)
	root := gokeepasslib.NewGroup()
	root.Name = "root"
	for _, title := range entries {
		entry := gokeepasslib.NewEntry()
		entry.Values = append(entry.Values,
			gokeepasslib.ValueData{Key: "Title", Value: gokeepasslib.V{Content: title}},
			gokeepasslib.ValueData{Key: "Password", Value: gokeepasslib.V{Content: "pw"}})
		ref := binary.CreateReference("blob.bin")
		ref.Value.ID = referenceID
		if referenceID < 0 {
			ref.Value.ID = binary.ID
		}
		entry.Binaries = append(entry.Binaries, ref)
		root.Entries = append(root.Entries, entry)
	}
	db.Content.Root = &gokeepasslib.RootData{Groups: []gokeepasslib.Group{root}}
	if err := db.LockProtectedEntries(); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "library.kdbx")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := gokeepasslib.NewEncoder(f).Encode(db); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestKDBX31AttachmentsAreDecoded(t *testing.T) {
	// Not valid base64 and long enough to be compressed: KDBX 3.1 stores it base64-encoded.
	content := bytes.Repeat([]byte("\x00\xff binary \x01"), 200)
	log, _ := logger()
	s, err := Open(Options{Database: writeWithLibrary(t, true, content, -1), Password: password}, log)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := s.Value("entry", "blob.bin"); err != nil || !bytes.Equal(v.Data, content) {
		t.Errorf("attachment of %d bytes = %d bytes, %v", len(content), len(v.Data), err)
	}
}

func TestKDBX4AttachmentWrittenByTheLibraryIsReturnedAsStored(t *testing.T) {
	content := []byte("YWJj")
	log, _ := logger()
	s, err := Open(Options{Database: writeWithLibrary(t, false, content, -1), Password: password}, log)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := s.Value("entry", "blob.bin"); err != nil || string(v.Data) != "YWJj" {
		t.Errorf("attachment = %q, %v", v.Data, err)
	}
}

func TestEntriesThatShareABinaryShareItsBytes(t *testing.T) {
	// KeePass stores a binary once; a copy per entry would multiply the memory of a large attachment.
	for _, kdbx3 := range []bool{false, true} {
		content := bytes.Repeat([]byte("\x00\xff shared \x01"), 1000)
		path := writeWithLibrary(t, kdbx3, content, -1, "one", "two", "three")
		log, _ := logger()
		s, err := Open(Options{Database: path, Password: password}, log)
		if err != nil {
			t.Fatal(err)
		}
		var first []byte
		for _, title := range []string{"one", "two", "three"} {
			v, err := s.Value(title, "blob.bin")
			if err != nil || !bytes.Equal(v.Data, content) {
				t.Fatalf("kdbx3=%v %s: %d bytes, %v", kdbx3, title, len(v.Data), err)
			}
			if first == nil {
				first = v.Data
			} else if &first[0] != &v.Data[0] {
				t.Errorf("kdbx3=%v %s: the attachment was copied instead of shared", kdbx3, title)
			}
		}
	}
}

func TestMissingBinaryFailsTheLoad(t *testing.T) {
	// A lookup that answers 404 for an attachment that exists would make ESO delete the Secret.
	path := writeWithLibrary(t, false, []byte("data"), 99)
	log, _ := logger()
	if _, err := Open(Options{Database: path, Password: password}, log); err == nil || !strings.Contains(err.Error(), "missing binary") {
		t.Fatalf("error = %v, want one about the missing binary", err)
	}
}

func TestReloadKeepsThePreviousVersionWhenAnAttachmentIsBroken(t *testing.T) {
	s, path := openMain(t)
	data, err := os.ReadFile(writeWithLibrary(t, false, []byte("data"), 99))
	if err != nil {
		t.Fatal(err)
	}
	replace(t, path, data)
	s.Refresh()
	if got, err := s.Fields("top"); err != nil || got["password"] != "top-pass" {
		t.Errorf("not serving the previous version: %v, %v", got, err)
	}
}

func TestReferenceErrorsNameTheFieldAndNeverTheValue(t *testing.T) {
	const secret = "S3CRET-PASSWORD"
	where := "field 'password' of entry 'apps/db'"
	known := &entry{uuid: "aa", title: "known", password: secret}
	tests := []struct {
		name  string
		value string
		all   []*entry
	}{
		{"broken reference", secret + "{REF:P@I:00000000000000000000000000000000}", nil},
		// The text is already partly resolved when the depth limit is hit, so it holds other entries' secrets.
		{"nested too deeply", "{REF:P@T:loop}" + secret, []*entry{known, {uuid: "bb", title: "loop", password: "{REF:P@T:loop}" + secret}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			snap := &snapshot{all: append(tt.all, known)}
			_, err := snap.resolve(tt.value, where)
			if !errors.Is(err, ErrBrokenReference) {
				t.Fatalf("error = %v, want %v", err, ErrBrokenReference)
			}
			if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "{REF") {
				t.Errorf("error leaks the field text: %q", err)
			}
			if !strings.Contains(err.Error(), where) {
				t.Errorf("error %q does not name %q", err, where)
			}
		})
	}
}

func TestStoreErrorNamesTheBrokenField(t *testing.T) {
	s, _ := openMain(t)
	_, err := s.Value("apps/postgres/broken", "password")
	if err == nil || !strings.Contains(err.Error(), "field 'password' of entry 'apps/postgres/broken'") || strings.Contains(err.Error(), "{REF") {
		t.Errorf("Value error = %v", err)
	}
	if _, err = s.Fields("apps/postgres/broken"); err == nil || !strings.Contains(err.Error(), "of entry 'apps/postgres/broken'") || strings.Contains(err.Error(), "{REF") {
		t.Errorf("Fields error = %v", err)
	}
}

func openFiles(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip("needs /proc/self/fd")
	}
	return len(entries)
}

func TestReloadsWithAKeyfileDoNotLeakFileDescriptors(t *testing.T) {
	dir := t.TempDir()
	keyfile := filepath.Join(dir, "keyfile")
	database := filepath.Join(dir, "keyonly.kdbx")
	for path, name := range map[string]string{keyfile: "keyed.key", database: "keyonly.kdbx"} {
		if err := os.WriteFile(path, fixture(t, name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	log, _ := logger()
	s, err := Open(Options{Database: database, Keyfile: keyfile}, log)
	if err != nil {
		t.Fatal(err)
	}
	// Without a collection the finalizer of an unclosed file cannot hide a leak.
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	before := openFiles(t)
	for range 30 {
		if _, err := s.load("reloaded"); err != nil {
			t.Fatal(err)
		}
	}
	if after := openFiles(t); after > before+3 {
		t.Errorf("open files grew from %d to %d over 30 reloads", before, after)
	}
}

// KeePass treats an empty password as no password. A key-only database therefore opens although the
// password file is empty (the Python service tried the empty string as a password and failed).
func TestEmptyPasswordWithKeyfileIsKeyOnly(t *testing.T) {
	dir := t.TempDir()
	keyfile := filepath.Join(dir, "keyfile")
	database := filepath.Join(dir, "keyonly.kdbx")
	passwordFile := filepath.Join(dir, "password")
	for path, content := range map[string][]byte{
		keyfile:      fixture(t, "keyed.key"),
		database:     fixture(t, "keyonly.kdbx"),
		passwordFile: []byte("\n"),
	} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	log, _ := logger()
	if _, err := Open(Options{Database: database, PasswordFile: passwordFile, Keyfile: keyfile}, log); err != nil {
		t.Errorf("empty password file with a key file: %v", err)
	}
	if _, err := Open(Options{Database: database, Password: "", Keyfile: keyfile}, log); err != nil {
		t.Errorf("empty password with a key file: %v", err)
	}
}
