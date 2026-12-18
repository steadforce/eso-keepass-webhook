package tlscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newAuthority(t *testing.T) authority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return authority{cert, key, pool}
}

// issue writes a certificate for webhook.test with the given serial number and returns the PEM files.
func (a authority) issue(t *testing.T, serial int64) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "webhook.test"}, DNSNames: []string{"webhook.test"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	// A file that is replaced within the timestamp granularity must still be noticed: the signature has the size too,
	// but make the test independent of that.
	later := time.Now().Add(time.Duration(len(data)) * time.Microsecond)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatal(err)
	}
}

func logger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// serial connects with the CA pool and returns the serial number of the certificate that the server presented.
func serial(t *testing.T, url string, pool *x509.CertPool) int64 {
	t.Helper()
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: pool, ServerName: "webhook.test"},
		DisableKeepAlives: true, // a new handshake every time
	}}
	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.TLS.PeerCertificates[0].SerialNumber.Int64()
}

func start(t *testing.T, certFile, keyFile string) *httptest.Server {
	t.Helper()
	r, err := New(certFile, keyFile, logger())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	srv.TLS = r.Config()
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestServesTheCertificateAndPicksUpARenewedOne(t *testing.T) {
	ca := newAuthority(t)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	c, k := ca.issue(t, 10)
	write(t, certFile, c)
	write(t, keyFile, k)
	srv := start(t, certFile, keyFile)

	if got := serial(t, srv.URL, ca.pool); got != 10 {
		t.Fatalf("serial = %d, want 10", got)
	}

	c, k = ca.issue(t, 11)
	write(t, keyFile, k)
	write(t, certFile, c)
	if got := serial(t, srv.URL, ca.pool); got != 11 {
		t.Errorf("after renewal serial = %d, want 11", got)
	}
}

func TestKeepsThePreviousCertificateWhenTheRenewedOneIsBroken(t *testing.T) {
	ca := newAuthority(t)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	c, k := ca.issue(t, 20)
	write(t, certFile, c)
	write(t, keyFile, k)
	srv := start(t, certFile, keyFile)

	// A certificate with the key of another one, as when the two files are replaced one after the other.
	c2, _ := ca.issue(t, 21)
	write(t, certFile, c2)
	if got := serial(t, srv.URL, ca.pool); got != 20 {
		t.Errorf("mismatched pair: serial = %d, want 20", got)
	}
	write(t, certFile, []byte("not a certificate"))
	if got := serial(t, srv.URL, ca.pool); got != 20 {
		t.Errorf("garbage: serial = %d, want 20", got)
	}
	if err := os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}
	if got := serial(t, srv.URL, ca.pool); got != 20 {
		t.Errorf("missing key: serial = %d, want 20", got)
	}

	// Once a valid pair is there again, it is used.
	c3, k3 := ca.issue(t, 22)
	write(t, certFile, c3)
	write(t, keyFile, k3)
	if got := serial(t, srv.URL, ca.pool); got != 22 {
		t.Errorf("recovered: serial = %d, want 22", got)
	}
}

func TestNewRejectsFilesThatDoNotWork(t *testing.T) {
	ca := newAuthority(t)
	dir := t.TempDir()
	certFile, keyFile, otherKey := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), filepath.Join(dir, "other.key")
	c, k := ca.issue(t, 30)
	_, ok := ca.issue(t, 31)
	write(t, certFile, c)
	write(t, keyFile, k)
	write(t, otherKey, ok)
	if _, err := New(certFile, keyFile, logger()); err != nil {
		t.Fatalf("valid pair: %v", err)
	}
	for name, files := range map[string][2]string{
		"missing certificate":  {filepath.Join(dir, "none.crt"), keyFile},
		"missing key":          {certFile, filepath.Join(dir, "none.key")},
		"key of another pair":  {certFile, otherKey},
		"certificate as a key": {certFile, certFile},
	} {
		if _, err := New(files[0], files[1], logger()); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestRefusesOldProtocolVersions(t *testing.T) {
	ca := newAuthority(t)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	c, k := ca.issue(t, 40)
	write(t, certFile, c)
	write(t, keyFile, k)
	srv := start(t, certFile, keyFile)
	// MinVersion has to be lowered as well: with Go's default minimum (1.2) the client refuses to start the handshake
	// and the test would pass without the server ever seeing it.
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{RootCAs: ca.pool, ServerName: "webhook.test", MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}) //nolint:gosec // the test offers an old version on purpose
	if err == nil {
		_ = conn.Close()
		t.Fatal("TLS 1.1 was accepted")
	}
	// The server's alert, not a client-side configuration error.
	if !strings.Contains(err.Error(), "protocol version not supported") {
		t.Errorf("expected the server to refuse the protocol version, got: %v", err)
	}
}
