package config

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func testLogger() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, nil)), &buf
}

func TestFromEnvReadsTokenFile(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := FromEnv(env(map[string]string{"KDBX_PATH": "/db.kdbx", "KDBX_PASSWORD_FILE": "/pw", "AUTH_TOKEN_FILE": tokenFile}))
	if err != nil {
		t.Fatal(err)
	}
	if c.AuthToken != "from-file" || c.AuthTokenFile != tokenFile || c.PasswordFile != "/pw" {
		t.Errorf("config = %+v", c)
	}
	if c.ReloadInterval != 10*time.Second || c.Port != 8080 || c.LogLevel != slog.LevelInfo {
		t.Errorf("defaults = %+v", c)
	}
}

func TestFromEnvRejectsIncompleteConfig(t *testing.T) {
	tests := map[string]map[string]string{
		"no database":                 {"KDBX_PASSWORD": "pw", "AUTH_TOKEN": "t"},
		"no credentials":              {"KDBX_PATH": "/db.kdbx", "AUTH_TOKEN": "t"},
		"no token":                    {"KDBX_PATH": "/db.kdbx", "KDBX_PASSWORD": "pw"},
		"token file missing":          {"KDBX_PATH": "/db.kdbx", "KDBX_PASSWORD": "pw", "AUTH_TOKEN_FILE": "/does/not/exist"},
		"TLS certificate without key": {"KDBX_PATH": "/db.kdbx", "KDBX_PASSWORD": "pw", "AUTH_TOKEN": "t", "TLS_CERT_FILE": "/tls.crt"},
		"TLS key without certificate": {"KDBX_PATH": "/db.kdbx", "KDBX_PASSWORD": "pw", "AUTH_TOKEN": "t", "TLS_KEY_FILE": "/tls.key"},
	}
	for name, vars := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := FromEnv(env(vars)); err == nil {
				t.Error("accepted an incomplete configuration")
			}
		})
	}
}

func TestFromEnvValidatesValues(t *testing.T) {
	base := map[string]string{"KDBX_PATH": "/db.kdbx", "KDBX_PASSWORD": "pw", "AUTH_TOKEN": "t"}
	tests := []struct {
		name, key, value string
		valid            bool
	}{
		{"interval 30", "KDBX_RELOAD_INTERVAL", "30", true},
		{"interval 0.5", "KDBX_RELOAD_INTERVAL", "0.5", true},
		{"interval 0", "KDBX_RELOAD_INTERVAL", "0", false},
		{"interval negative", "KDBX_RELOAD_INTERVAL", "-1", false},
		{"interval nan", "KDBX_RELOAD_INTERVAL", "nan", false},
		{"interval infinite", "KDBX_RELOAD_INTERVAL", "inf", false},
		{"interval below a nanosecond", "KDBX_RELOAD_INTERVAL", "0.0000000001", false},
		{"interval below a millisecond", "KDBX_RELOAD_INTERVAL", "0.0001", false},
		{"interval one millisecond", "KDBX_RELOAD_INTERVAL", "0.001", true},
		{"interval beyond a duration", "KDBX_RELOAD_INTERVAL", "1e12", false},
		{"interval text", "KDBX_RELOAD_INTERVAL", "soon", false},
		{"port", "PORT", "9090", true},
		{"port 0", "PORT", "0", false},
		{"port too high", "PORT", "70000", false},
		{"port text", "PORT", "http", false},
		{"level lower case", "LOG_LEVEL", "debug", true},
		{"level warning", "LOG_LEVEL", "WARNING", true},
		{"level unknown", "LOG_LEVEL", "LOUD", false},
		{"level fatal", "LOG_LEVEL", "fatal", true},
		{"level notset", "LOG_LEVEL", "NOTSET", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vars := map[string]string{tt.key: tt.value}
			for k, v := range base {
				vars[k] = v
			}
			_, err := FromEnv(env(vars))
			if (err == nil) != tt.valid {
				t.Errorf("error = %v, want valid = %v", err, tt.valid)
			}
		})
	}
	// The names that Python's logging accepted map to the same severities.
	for name, want := range map[string]slog.Level{
		"NOTSET": slog.LevelDebug, "DEBUG": slog.LevelDebug, "INFO": slog.LevelInfo, "WARN": slog.LevelWarn,
		"WARNING": slog.LevelWarn, "ERROR": slog.LevelError, "CRITICAL": slog.LevelError, "FATAL": slog.LevelError,
	} {
		c, err := FromEnv(env(map[string]string{"KDBX_PATH": "/d", "KDBX_PASSWORD": "pw", "AUTH_TOKEN": "t", "LOG_LEVEL": name}))
		if err != nil || c.LogLevel != want {
			t.Errorf("LOG_LEVEL %s = %v, %v; want %v", name, c.LogLevel, err, want)
		}
	}
	c, err := FromEnv(env(map[string]string{"KDBX_PATH": "/d", "KDBX_PASSWORD": "pw", "AUTH_TOKEN": "t", "KDBX_RELOAD_INTERVAL": "0.5"}))
	if err != nil || c.ReloadInterval != 500*time.Millisecond {
		t.Errorf("interval = %v, %v", c.ReloadInterval, err)
	}
}

func TestSecretFileReloadsOnChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	write := func(s string) {
		t.Helper()
		// A different size changes the signature even if the clock has not moved.
		if err := os.WriteFile(path+".tmp", []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".tmp", path); err != nil {
			t.Fatal(err)
		}
	}
	write("old\n")
	log, _ := testLogger()
	secret, err := NewSecretFile(path, log)
	if err != nil {
		t.Fatal(err)
	}
	if got := secret.Get(); got != "old" {
		t.Fatalf("Get = %q", got)
	}
	write("rotated\n")
	if got := secret.Get(); got != "rotated" {
		t.Errorf("Get = %q, want the rotated value", got)
	}
}

func TestSecretFileKeepsValueOnBadChange(t *testing.T) {
	for _, change := range []string{"empty", "deleted"} {
		t.Run(change, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "token")
			if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
				t.Fatal(err)
			}
			log, logs := testLogger()
			secret, err := NewSecretFile(path, log)
			if err != nil {
				t.Fatal(err)
			}
			if change == "empty" {
				_ = os.Remove(path)
				_ = os.WriteFile(path, nil, 0o600)
			} else {
				_ = os.Remove(path)
			}
			if got := secret.Get(); got != "old" {
				t.Errorf("Get = %q, want the previous value", got)
			}
			if !strings.Contains(logs.String(), "level=ERROR") {
				t.Errorf("no error logged: %s", logs)
			}
			_ = os.Remove(path)
			if err := os.WriteFile(path, []byte("new-token"), 0o600); err != nil {
				t.Fatal(err)
			}
			if got := secret.Get(); got != "new-token" {
				t.Errorf("Get = %q, want the new token", got)
			}
		})
	}
}

func TestNewSecretFileFailsForMissingFile(t *testing.T) {
	log, _ := testLogger()
	if _, err := NewSecretFile(filepath.Join(t.TempDir(), "missing"), log); err == nil {
		t.Error("accepted a missing file")
	}
}

func TestFromEnvReadsTheTLSFiles(t *testing.T) {
	base := map[string]string{"KDBX_PATH": "/db.kdbx", "KDBX_PASSWORD": "pw", "AUTH_TOKEN": "t"}
	c, err := FromEnv(env(base))
	if err != nil || c.TLSCertFile != "" || c.TLSKeyFile != "" {
		t.Errorf("without TLS: %+v, %v", c, err)
	}
	base["TLS_CERT_FILE"], base["TLS_KEY_FILE"] = "/tls.crt", "/tls.key"
	if c, err = FromEnv(env(base)); err != nil || c.TLSCertFile != "/tls.crt" || c.TLSKeyFile != "/tls.key" {
		t.Errorf("with TLS: %+v, %v", c, err)
	}
}
