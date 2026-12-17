// Command eso-keepass-webhook serves KeePass entries to the External Secrets Operator webhook provider.
package main

import (
	"context"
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

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	db.Watch(ctx, cfg.ReloadInterval)

	srv := &http.Server{
		Addr:              ":" + strconv.Itoa(cfg.Port),
		Handler:           server.New(db, authToken, log),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()

	log.Info("listening", "port", cfg.Port)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
