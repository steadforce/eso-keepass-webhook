// Package config reads the configuration from environment variables.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/steadforce/eso-keepass-webhook/internal/filesig"
)

const maxIntervalSeconds = 365 * 24 * 60 * 60

// Config is the configuration of the service.
type Config struct {
	Database       string
	Password       string
	PasswordFile   string
	Keyfile        string
	AuthToken      string
	AuthTokenFile  string
	TLSCertFile    string
	TLSKeyFile     string
	Port           int
	LogLevel       slog.Level
	ReloadInterval time.Duration
}

// FromEnv builds the configuration from environment variables. get returns "" for unset variables.
func FromEnv(get func(string) string) (Config, error) {
	c := Config{
		Database:      get("KDBX_PATH"),
		Password:      get("KDBX_PASSWORD"),
		PasswordFile:  get("KDBX_PASSWORD_FILE"),
		Keyfile:       get("KDBX_KEYFILE"),
		AuthTokenFile: get("AUTH_TOKEN_FILE"),
		TLSCertFile:   get("TLS_CERT_FILE"),
		TLSKeyFile:    get("TLS_KEY_FILE"),
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return Config{}, errors.New("TLS_CERT_FILE and TLS_KEY_FILE have to be set together")
	}
	if c.Database == "" {
		return Config{}, errors.New("KDBX_PATH is required")
	}
	if c.Password == "" && c.PasswordFile == "" && c.Keyfile == "" {
		return Config{}, errors.New("one of KDBX_PASSWORD_FILE, KDBX_PASSWORD or KDBX_KEYFILE is required")
	}

	if c.AuthTokenFile != "" {
		token, err := filesig.ReadSecret(c.AuthTokenFile)
		if err != nil {
			return Config{}, err
		}
		c.AuthToken = token
	} else {
		c.AuthToken = get("AUTH_TOKEN")
	}
	if c.AuthToken == "" {
		return Config{}, errors.New("AUTH_TOKEN_FILE or AUTH_TOKEN is required")
	}

	port, err := strconv.Atoi(orDefault(get("PORT"), "8080"))
	if err != nil || port < 1 || port > 65535 {
		return Config{}, fmt.Errorf("PORT must be a number between 1 and 65535, got %q", get("PORT"))
	}
	c.Port = port

	level, err := parseLevel(orDefault(get("LOG_LEVEL"), "INFO"))
	if err != nil {
		return Config{}, err
	}
	c.LogLevel = level

	seconds, err := strconv.ParseFloat(orDefault(get("KDBX_RELOAD_INTERVAL"), "10"), 64)
	// A ticker needs a positive duration, and a duration holds at most about 292 years.
	if err != nil || math.IsNaN(seconds) || seconds < 0.001 || seconds > maxIntervalSeconds {
		return Config{}, errors.New("KDBX_RELOAD_INTERVAL must be a number of seconds between 0.001 and 31536000 (one year)")
	}
	c.ReloadInterval = time.Duration(seconds * float64(time.Second))
	return c, nil
}

func orDefault(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func parseLevel(name string) (slog.Level, error) {
	switch strings.ToUpper(name) {
	case "DEBUG", "NOTSET": // the Python service passed the name to logging, where NOTSET lets everything through
		return slog.LevelDebug, nil
	case "INFO":
		return slog.LevelInfo, nil
	case "WARNING", "WARN":
		return slog.LevelWarn, nil
	case "ERROR", "CRITICAL", "FATAL":
		return slog.LevelError, nil
	}
	return 0, fmt.Errorf("LOG_LEVEL must be DEBUG, INFO, WARNING, ERROR, CRITICAL, FATAL or NOTSET, got %q", name)
}

// SecretFile is a secret read from a file and read again whenever the file changes.
// A change that leaves the file unreadable or empty keeps the previous value.
type SecretFile struct {
	path string
	log  *slog.Logger

	mu    sync.Mutex
	sig   filesig.Signature
	value string
}

// NewSecretFile reads the file once; it fails if that is not possible.
func NewSecretFile(path string, log *slog.Logger) (*SecretFile, error) {
	sig := filesig.Of(path)
	value, err := filesig.ReadSecret(path)
	if err != nil {
		return nil, err
	}
	return &SecretFile{path: path, log: log, sig: sig, value: value}, nil
}

// Get returns the current secret.
func (s *SecretFile) Get() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	sig := filesig.Of(s.path)
	if sig == s.sig {
		return s.value
	}
	s.sig = sig
	value, err := filesig.ReadSecret(s.path)
	if err != nil {
		s.log.Error("cannot read the secret file; keeping the previous value", "path", s.path, "error", err)
		return s.value
	}
	if value == "" {
		s.log.Error("the secret file is empty; keeping the previous value", "path", s.path)
		return s.value
	}
	s.value = value
	s.log.Info("reloaded the secret file", "path", s.path)
	return value
}
