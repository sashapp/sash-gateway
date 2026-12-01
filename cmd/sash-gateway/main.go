// Command sash-gateway runs the gateway a sharer places in front of their StashApp.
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

	"github.com/sashapp/sash-gateway/internal/config"
	"github.com/sashapp/sash-gateway/internal/gateway"
	"github.com/sashapp/sash-gateway/internal/version"
)

// shutdownGrace is how long requests in flight get to finish once the gateway is told to stop.
const shutdownGrace = 10 * time.Second

func main() {
	showVersion := flag.Bool("version", false, "print the gateway version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version.Version)
		return
	}

	cfg, err := config.Load(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sash-gateway "+version.Version+": refusing to start, the configuration is unusable:")
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := serve(cfg, logger); err != nil {
		logger.Error("the gateway stopped", "error", err)
		os.Exit(1)
	}
}

// serve answers requests on the configured address until the process is interrupted or
// terminated, then lets requests in flight finish for up to shutdownGrace.
//
// There is no write timeout, because a media stream legitimately runs for as long as the scene.
func serve(cfg config.Config, logger *slog.Logger) error {
	server := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           gateway.New(cfg.PairingSecret, version.Version),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	failed := make(chan error, 1)
	go func() {
		logger.Info("serving", "version", version.Version, "address", cfg.ListenAddr)
		failed <- server.ListenAndServe()
	}()

	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}

	logger.Info("stopping")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		return err
	}
	if err := <-failed; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
