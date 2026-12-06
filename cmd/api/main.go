package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/MSK998/authz-service/internal/bootstrap"
	"github.com/MSK998/authz-service/internal/server"
	"github.com/MSK998/authz-service/internal/store"
	"github.com/MSK998/authz-service/internal/telemetry"
)

// shutdownTimeout bounds each shutdown step (draining requests, flushing
// telemetry).
const shutdownTimeout = 10 * time.Second

func main() {
	addr := flag.String("addr", "127.0.0.1:9876", "listen address")
	dbPath := flag.String("db", "./store.db", "path to the SQLite database")
	doBootstrap := flag.Bool("bootstrap", false, "create the root tenant and its first key on startup, if absent")
	flag.Parse()

	// Also captures the standard log package (e.g. goose's migration lines).
	slog.SetDefault(telemetry.NewLogger(os.Stderr))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	shutdownTelemetry, err := telemetry.Setup(ctx)
	if err != nil {
		slog.Error("telemetry setup failed", "error", err)
		os.Exit(1)
	}
	if telemetry.Enabled() {
		slog.Info("telemetry: exporting via OTLP")
	}

	// fatal logs, flushes telemetry so the error record is exported, and exits.
	fatal := func(msg string, err error) {
		slog.Error(msg, "error", err)
		tctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		_ = shutdownTelemetry(tctx)
		os.Exit(1)
	}

	db, err := store.New(*dbPath)
	if err != nil {
		fatal("open database", err)
	}

	if err := db.Migrate(); err != nil {
		fatal("migrate", err)
	}

	if *doBootstrap {
		key, err := bootstrap.CreateRoot(context.Background(), db)
		switch {
		case errors.Is(err, bootstrap.ErrRootExists):
			// Already initialised; stay quiet so restarts do not repeat secrets.
		case err != nil:
			fatal("bootstrap", err)
		default:
			// Straight to stderr, deliberately not through slog: the key must
			// never be exported over OTLP. It still lands in container logs;
			// see the README warning.
			fmt.Fprintf(os.Stderr, "root tenant created - first API key (shown once, copy it now): %s\n", key)
		}
	}

	hs := &http.Server{
		Addr:              *addr,
		Handler:           server.Handler(db),
		ReadHeaderTimeout: 10 * time.Second,
	}
	serveErr := make(chan error, 1)
	go func() {
		slog.Info("listening", "addr", *addr)
		serveErr <- hs.ListenAndServe()
	}()

	failed := false
	select {
	case err := <-serveErr:
		// The listener failed (e.g. port in use): still flush telemetry and
		// close the database below, then exit non-zero.
		slog.Error("serve", "error", err)
		failed = true
	case <-ctx.Done():
		slog.Info("shutting down")
	}
	stop() // a second signal now kills the process immediately

	sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := hs.Shutdown(sctx); err != nil {
		slog.Error("http shutdown", "error", err)
	}

	tctx, tcancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer tcancel()
	if err := shutdownTelemetry(tctx); err != nil {
		// The OTLP log pipeline is gone by now; this reaches stderr only.
		slog.Error("telemetry shutdown", "error", err)
	}

	// After the HTTP server has drained, so no request is mid-query.
	if err := db.Close(); err != nil {
		slog.Error("close database", "error", err)
	}
	if failed {
		os.Exit(1)
	}
}
