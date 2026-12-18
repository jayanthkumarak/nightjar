// Command api-server serves the Nightjar control-plane API
// (api/openapi.yaml). Skeleton from T0.7: generated handlers with
// fixture data behind the real routing and contract tests;
// persistence and auth arrive in Phase 3.
package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// version is reported by GET /api/v1/health; packaging sets it via
// -ldflags -X main.version=... in a later phase.
var version = "dev"

func main() {
	addr := os.Getenv("NJ_HTTP_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           newHandler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	slog.Info("api-server listening", "addr", addr, "version", version)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		slog.Error("api-server exited", "err", err)
		os.Exit(1)
	}
}
