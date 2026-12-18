// Package server is the HTTP API for the External Secrets Operator webhook provider.
//
// GET /v1/secret?path=<Group/Entry>&property=<name> returns a field's raw value or an attachment's
// content, or all fields of the entry as a JSON object when property is empty. ESO treats a 404 as
// "secret deleted", so it is only returned when the entry or field really does not exist.
package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/steadforce/eso-keepass-webhook/internal/store"
)

// Lookup is the part of the store the API needs.
type Lookup interface {
	Fields(path string) (map[string]string, error)
	Value(path, name string) (store.Value, error)
}

// New returns the HTTP handler. authToken is called for every request, so a rotated token takes effect at once.
func New(lookup Lookup, authToken func() string, log *slog.Logger) http.Handler {
	h := &handler{lookup: lookup, authToken: authToken, log: log}
	mux := http.NewServeMux()
	// A GET pattern also serves HEAD; other methods get 405, like the Python service did.
	mux.HandleFunc("GET /v1/secret", h.secret)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { text(w, http.StatusOK, "ok") })
	// The Python service redirected the paths with a trailing slash. Without this a client with such a URL
	// would get 404, which ESO takes as "secret missing" and a probe as "unhealthy".
	redirectTrailingSlash(mux, "/v1/secret")
	redirectTrailingSlash(mux, "/healthz")
	return mux
}

// redirectTrailingSlash answers GET path+"/" (exactly that) with a 307 to path, keeping the query.
func redirectTrailingSlash(mux *http.ServeMux, path string) {
	mux.HandleFunc("GET "+path+"/{$}", func(w http.ResponseWriter, r *http.Request) {
		target := path
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusTemporaryRedirect) //nolint:gosec // the target starts with a fixed path; client input only follows the "?"
	})
}

type handler struct {
	lookup    Lookup
	authToken func() string
	log       *slog.Logger
}

func (h *handler) authorized(r *http.Request) bool {
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	expected := h.authToken()
	if !strings.EqualFold(scheme, "bearer") || expected == "" {
		return false
	}
	// Compare digests, so the comparison takes the same time whatever the length of the token.
	got, want := sha256.Sum256([]byte(token)), sha256.Sum256([]byte(expected))
	return subtle.ConstantTimeCompare(got[:], want[:]) == 1
}

func (h *handler) secret(w http.ResponseWriter, r *http.Request) {
	if !h.authorized(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		text(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	query := r.URL.Query()
	path, property := last(query["path"]), last(query["property"])
	if strings.Trim(path, "/") == "" {
		text(w, http.StatusBadRequest, "query parameter 'path' is required")
		return
	}

	if property == "" {
		fields, err := h.lookup.Fields(path)
		if err != nil {
			h.fail(w, path, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(fields)
		return
	}

	value, err := h.lookup.Value(path, property)
	if err != nil {
		h.fail(w, path, err)
		return
	}
	if value.Binary {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(value.Data)
		return
	}
	text(w, http.StatusOK, value.Text)
}

func (h *handler) fail(w http.ResponseWriter, path string, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		text(w, http.StatusNotFound, err.Error())
	case errors.Is(err, store.ErrAmbiguous):
		text(w, http.StatusConflict, err.Error())
	default:
		// Not a 404: ESO would delete the Secret.
		h.log.Error("lookup failed", "path", path, "error", err)
		text(w, http.StatusInternalServerError, err.Error())
	}
}

func text(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body)) //nolint:gosec // plain text with an explicit content type, no HTML is rendered
}

// last returns the last value of a repeated query parameter, like the Python service did.
func last(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[len(values)-1]
}
