// Package tlscert serves a TLS certificate from files and picks up a renewed one without a restart.
package tlscert

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"sync"

	"github.com/steadforce/eso-keepass-webhook/internal/filesig"
)

// Reloader holds the certificate of the server. cert-manager renews a certificate by replacing the files
// of the mounted Secret, so the files are checked on every handshake (two stat calls) and read again
// when they changed. A renewed pair that cannot be loaded leaves the previous certificate in place.
type Reloader struct {
	certFile, keyFile string
	log               *slog.Logger

	mu   sync.Mutex
	sigs [2]filesig.Signature
	cert *tls.Certificate
}

// New loads the certificate once, so a wrong path or a key that does not belong to the certificate stops
// the service at start.
func New(certFile, keyFile string, log *slog.Logger) (*Reloader, error) {
	r := &Reloader{certFile: certFile, keyFile: keyFile, log: log}
	r.sigs = r.signatures()
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("cannot load the TLS certificate: %w", err)
	}
	r.cert = &cert
	return r, nil
}

func (r *Reloader) signatures() [2]filesig.Signature {
	return [2]filesig.Signature{filesig.Of(r.certFile), filesig.Of(r.keyFile)}
}

// GetCertificate is the tls.Config callback.
func (r *Reloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// Read the signature before the files: a change in between is noticed at the next handshake.
	if sigs := r.signatures(); sigs != r.sigs {
		r.sigs = sigs
		if cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile); err != nil {
			r.log.Error("cannot load the renewed TLS certificate; keeping the previous one", "error", err)
		} else {
			r.cert = &cert
			r.log.Info("loaded the renewed TLS certificate")
		}
	}
	return r.cert, nil
}

// Config returns the TLS settings for the server: TLS 1.2 or newer, and the reloading certificate.
func (r *Reloader) Config() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: r.GetCertificate}
}
