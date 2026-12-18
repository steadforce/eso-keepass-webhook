package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/steadforce/eso-keepass-webhook/internal/store"
)

const token = "test-token"

var cert = []byte("\x30\x82\x01\x0a\xff binary certificate")

func newServer(t *testing.T, tokenFn func() string) *httptest.Server {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "main.kdbx"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "test.kdbx")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s, err := store.Open(store.Options{Database: path, Password: "test-password"}, log)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(s, tokenFn, log))
	t.Cleanup(srv.Close)
	return srv
}

// response is what a test looks at: the body is read and closed already.
type response struct {
	StatusCode int
	Header     http.Header
}

func get(t *testing.T, url, authorization string) (*response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	if closeErr := resp.Body.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		t.Fatal(err)
	}
	return &response{StatusCode: resp.StatusCode, Header: resp.Header}, body
}

func authorized(t *testing.T, srv *httptest.Server, query string) (*response, []byte) {
	t.Helper()
	return get(t, srv.URL+"/v1/secret?"+query, "Bearer "+token)
}

func TestPropertyReturnsRawValue(t *testing.T) {
	srv := newServer(t, func() string { return token })
	resp, body := authorized(t, srv, "path=apps%2Fpostgres%2Fadmin&property=password")
	if resp.StatusCode != 200 || string(body) != "pg-pass" {
		t.Errorf("status %d, body %q", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Errorf("content type %q", ct)
	}
}

func TestCustomPropertyWithSpace(t *testing.T) {
	// ESO encodes query values with Go's url.QueryEscape, which turns spaces into "+".
	srv := newServer(t, func() string { return token })
	resp, body := authorized(t, srv, "path=apps%2Fpostgres%2Fadmin&property=API+KEY")
	if resp.StatusCode != 200 || string(body) != "abc 123" {
		t.Errorf("status %d, body %q", resp.StatusCode, body)
	}
}

func TestAttachmentReturnsRawBytes(t *testing.T) {
	srv := newServer(t, func() string { return token })
	resp, body := authorized(t, srv, "path=apps/postgres/admin&property=tls.crt")
	if resp.StatusCode != 200 || !bytes.Equal(body, cert) {
		t.Errorf("status %d, body %q", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/octet-stream" {
		t.Errorf("content type %q", ct)
	}
}

func TestWithoutPropertyReturnsAllFields(t *testing.T) {
	srv := newServer(t, func() string { return token })
	for _, query := range []string{"path=apps/postgres/admin&property=", "path=apps/postgres/admin"} {
		resp, body := authorized(t, srv, query)
		var fields map[string]string
		if err := json.Unmarshal(body, &fields); err != nil {
			t.Fatalf("%q: %v (%s)", query, err, body)
		}
		if resp.StatusCode != 200 || fields["username"] != "pgadmin" || fields["API KEY"] != "abc 123" {
			t.Errorf("%q: status %d, fields %v", query, resp.StatusCode, fields)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("content type %q", ct)
		}
	}
}

func TestJSONDoesNotEscapeHTMLCharacters(t *testing.T) {
	srv := newServer(t, func() string { return token })
	_, body := authorized(t, srv, "path=apps/postgres/by-title")
	_, raw := authorized(t, srv, "path=apps/postgres/admin")
	if bytes.Contains(body, []byte(`\u003c`)) || bytes.Contains(raw, []byte(`\u0026`)) {
		t.Errorf("HTML characters are escaped: %s %s", body, raw)
	}
}

func TestErrors(t *testing.T) {
	srv := newServer(t, func() string { return token })
	tests := []struct {
		query  string
		status int
	}{
		{"", 400},
		{"path=/", 400},
		{"path=missing", 404},
		{"path=top&property=missing", 404},
		{"path=apps/twice", 409},
		{"path=apps/clash&property=config", 409},
		{"path=apps/postgres/broken&property=password", 500},
	}
	for _, tt := range tests {
		t.Run(tt.query, func(t *testing.T) {
			if resp, _ := authorized(t, srv, tt.query); resp.StatusCode != tt.status {
				t.Errorf("status %d, want %d", resp.StatusCode, tt.status)
			}
		})
	}
}

func TestRepeatedParameterUsesTheLastValue(t *testing.T) {
	srv := newServer(t, func() string { return token })
	resp, body := authorized(t, srv, "path=missing&path=top&property=password")
	if resp.StatusCode != 200 || string(body) != "top-pass" {
		t.Errorf("status %d, body %q", resp.StatusCode, body)
	}
}

func TestRejectsBadToken(t *testing.T) {
	srv := newServer(t, func() string { return token })
	for _, header := range []string{"", "Bearer wrong", "Basic " + token, token, "Bearer", "Bearer  " + token} {
		resp, _ := get(t, srv.URL+"/v1/secret?path=top", header)
		if resp.StatusCode != 401 {
			t.Errorf("Authorization %q: status %d, want 401", header, resp.StatusCode)
		}
		if resp.Header.Get("WWW-Authenticate") != "Bearer" {
			t.Errorf("Authorization %q: no WWW-Authenticate header", header)
		}
	}
	if resp, _ := get(t, srv.URL+"/v1/secret?path=top", "bearer "+token); resp.StatusCode != 200 {
		t.Errorf("lower-case scheme: status %d, want 200", resp.StatusCode)
	}
}

func TestRejectsEverythingWithoutConfiguredToken(t *testing.T) {
	srv := newServer(t, func() string { return "" })
	if resp, _ := get(t, srv.URL+"/v1/secret?path=top", "Bearer "); resp.StatusCode != 401 {
		t.Errorf("status %d, want 401", resp.StatusCode)
	}
}

func TestRotatedTokenTakesEffectAtOnce(t *testing.T) {
	current := "old"
	srv := newServer(t, func() string { return current })
	if resp, _ := get(t, srv.URL+"/v1/secret?path=top", "Bearer old"); resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	current = "new"
	if resp, _ := get(t, srv.URL+"/v1/secret?path=top", "Bearer old"); resp.StatusCode != 401 {
		t.Errorf("old token: status %d, want 401", resp.StatusCode)
	}
	if resp, _ := get(t, srv.URL+"/v1/secret?path=top", "Bearer new"); resp.StatusCode != 200 {
		t.Errorf("new token: status %d, want 200", resp.StatusCode)
	}
}

func TestOnlyGetAndHeadAreAllowed(t *testing.T) {
	srv := newServer(t, func() string { return token })
	for _, tt := range []struct {
		method string
		status int
	}{{http.MethodGet, 200}, {http.MethodHead, 200}, {http.MethodPost, 405}, {http.MethodPut, 405}, {http.MethodDelete, 405}, {http.MethodPatch, 405}} {
		req, err := http.NewRequest(tt.method, srv.URL+"/v1/secret?path=top&property=password", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != tt.status {
			t.Errorf("%s: status %d, want %d", tt.method, resp.StatusCode, tt.status)
		}
		if tt.status == 405 && bytes.Contains(body, []byte("top-pass")) {
			t.Errorf("%s: the secret is in the body of the 405", tt.method)
		}
	}
}

func TestHealthzNeedsNoToken(t *testing.T) {
	srv := newServer(t, func() string { return token })
	if resp, body := get(t, srv.URL+"/healthz", ""); resp.StatusCode != 200 || string(body) != "ok" {
		t.Errorf("status %d, body %q", resp.StatusCode, body)
	}
}

func TestBrokenReferenceResponseDoesNotRepeatTheFieldText(t *testing.T) {
	srv := newServer(t, func() string { return token })
	resp, body := authorized(t, srv, "path=apps/postgres/broken&property=password")
	if resp.StatusCode != 500 || strings.Contains(string(body), "{REF") || !strings.Contains(string(body), "field 'password' of entry 'apps/postgres/broken'") {
		t.Errorf("status %d, body %q", resp.StatusCode, body)
	}
}

func TestTrailingSlashRedirectsLikeThePythonService(t *testing.T) {
	srv := newServer(t, func() string { return token })
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, tt := range []struct{ request, location string }{
		{"/v1/secret/?path=top&property=password", "/v1/secret?path=top&property=password"},
		{"/healthz/", "/healthz"},
	} {
		req, err := http.NewRequest(http.MethodGet, srv.URL+tt.request, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusTemporaryRedirect || resp.Header.Get("Location") != tt.location {
			t.Errorf("%s: status %d, Location %q, want 307 to %q", tt.request, resp.StatusCode, resp.Header.Get("Location"), tt.location)
		}
	}
	// A client that follows the redirect keeps its Authorization header and gets the value.
	if r, body := get(t, srv.URL+"/v1/secret/?path=top&property=password", "Bearer "+token); r.StatusCode != 200 || string(body) != "top-pass" {
		t.Errorf("followed: status %d, body %q", r.StatusCode, body)
	}
	if r, body := get(t, srv.URL+"/healthz/", ""); r.StatusCode != 200 || string(body) != "ok" {
		t.Errorf("followed health check: status %d, body %q", r.StatusCode, body)
	}
	// Other paths below them stay unknown.
	for _, path := range []string{"/v1/secret/other?path=top", "/healthz/other"} {
		if r, _ := get(t, srv.URL+path, "Bearer "+token); r.StatusCode != 404 {
			t.Errorf("%s: status %d, want 404", path, r.StatusCode)
		}
	}
}

// stubLookup serves fixed values, for tests whose input the KeePass fixtures do not hold.
type stubLookup map[string]string

func (l stubLookup) Fields(string) (map[string]string, error) { return l, nil }

func (l stubLookup) Value(_, name string) (store.Value, error) {
	return store.Value{Text: l[name]}, nil
}

func TestJSONKeepsHTMLCharactersAsTheyAre(t *testing.T) {
	// Go's encoder writes < > & as \u003c \u003e \u0026 unless told not to; the Python service never did,
	// and a password with these characters must reach the client unchanged, also when a parser is not involved.
	const value = "a<b>&c\u2028"
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := httptest.NewServer(New(stubLookup{"password": value}, func() string { return token }, log))
	t.Cleanup(srv.Close)
	resp, body := authorized(t, srv, "path=any")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if !bytes.Contains(body, []byte(`"a<b>&c`)) || bytes.Contains(body, []byte(`\u003c`)) || bytes.Contains(body, []byte(`\u0026`)) {
		t.Errorf("body %q escapes HTML characters", body)
	}
	var got map[string]string
	if err := json.Unmarshal(body, &got); err != nil || got["password"] != value {
		t.Errorf("decoded %q, %v", got["password"], err)
	}
}
