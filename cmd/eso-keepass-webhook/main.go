// Command eso-keepass-webhook serves KeePass entries to the External Secrets Operator webhook provider.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/steadforce/eso-keepass-webhook/internal/config"
	"github.com/steadforce/eso-keepass-webhook/internal/server"
	"github.com/steadforce/eso-keepass-webhook/internal/store"
	"github.com/steadforce/eso-keepass-webhook/internal/tlscert"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.FromEnv(os.Getenv)
	if err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: cfg.LogLevel}))

	authToken := func() string { return cfg.AuthToken }
	if cfg.AuthTokenFile != "" {
		secret, err := config.NewSecretFile(cfg.AuthTokenFile, log)
		if err != nil {
			return fmt.Errorf("invalid configuration: %w", err)
		}
		authToken = secret.Get
	}

	db, err := store.Open(store.Options{
		Database:     cfg.Database,
		Password:     cfg.Password,
		PasswordFile: cfg.PasswordFile,
		Keyfile:      cfg.Keyfile,
	}, log)
	if err != nil {
		return fmt.Errorf("cannot open %s: %w", cfg.Database, err)
	}

	var tlsConfig *tls.Config
	if cfg.TLSCertFile != "" {
		certs, err := tlscert.New(cfg.TLSCertFile, cfg.TLSKeyFile, log)
		if err != nil {
			return err
		}
		tlsConfig = certs.Config()
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	db.Watch(ctx, cfg.ReloadInterval)

	srv := &http.Server{
		Addr:              ":" + strconv.Itoa(cfg.Port),
		Handler:           server.New(db, authToken, log),
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	// Shutdown closes the listener at once, so ListenAndServe returns while requests are still being
	// answered: main has to wait for the shutdown to finish before it exits.
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil {
			log.Error("shutdown did not finish cleanly", "error", err)
		}
	}()

	log.Info("listening", "port", cfg.Port, "tls", tlsConfig != nil)
	var serveErr error
	if tlsConfig != nil {
		serveErr = srv.ListenAndServeTLS("", "") // the certificate comes from TLSConfig
	} else {
		serveErr = srv.ListenAndServe()
	}
	if err := serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
		stop()
		<-drained
		return err
	}
	<-drained
	return nil
}
