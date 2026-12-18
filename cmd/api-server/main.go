// Command api-server serves the Nightjar control-plane API
// (api/openapi.yaml).
package main

import (
	"context"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/pg"
	"github.com/jayanthkumarak/nightjar/internal/telemetry"
)

// version is reported by GET /api/v1/health; packaging sets it via
// -ldflags -X main.version=... in a later phase.
var version = "dev"

func main() {
	logger := telemetry.NewJSONLogger(os.Stdout)

	cfg, err := loadConfigFromEnv()
	if err != nil {
		logger.Error("api-server configuration error", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	store, err := pg.NewStore(ctx, cfg.DatabaseDSN)
	if err != nil {
		logger.Error("api-server database connection failed", "err", err)
		os.Exit(1)
	}
	defer store.Close()

	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           newHandler(store, logger),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	logger.Info("api-server listening", "addr", cfg.HTTPAddr, "version", version)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		logger.Error("api-server exited", "err", err)
		os.Exit(1)
	}
}
