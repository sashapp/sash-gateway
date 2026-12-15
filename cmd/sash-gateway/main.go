// Command sash-gateway runs the gateway a sharer places in front of their StashApp.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sashapp/sash-gateway/internal/config"
	"github.com/sashapp/sash-gateway/internal/gateway"
	"github.com/sashapp/sash-gateway/internal/lease"
	"github.com/sashapp/sash-gateway/internal/library"
	"github.com/sashapp/sash-gateway/internal/limits"
	"github.com/sashapp/sash-gateway/internal/owner"
	"github.com/sashapp/sash-gateway/internal/proxy"
	"github.com/sashapp/sash-gateway/internal/revocation"
	"github.com/sashapp/sash-gateway/internal/stashcheck"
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	server := &http.Server{
		Addr: cfg.ListenAddr,
		Handler: gateway.New(gateway.Config{
			PairingSecret: cfg.PairingSecret,
			Version:       version.Version,
			Verifier:      lease.NewVerifier(issuerKeys(ctx, cfg.IssuerKeys, logger)),
			Revocations:   revocations(ctx, cfg.RevocationsURL, logger),
			Owner:         ownerGuard(cfg),
			StashApp:      proxy.New(cfg.StashAppURL, cfg.StashAppAPIKey, logger),
			OwnerStashApp: proxy.ForOwner(cfg.StashAppURL, cfg.StashAppAPIKey, logger),
			Library:       library.New(cfg.StashAppURL, cfg.StashAppAPIKey, nil, logger),
			Logger:        logger,
			MaxStreams:    cfg.MaxStreams,
			Bandwidth:     bandwidth(cfg.MaxBandwidth),
		}),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	go stashcheck.New(cfg.StashAppURL, cfg.StashAppAPIKey, nil, logger).Run(ctx)

	failed := make(chan error, 1)
	go func() {
		logger.Info("serving", "version", version.Version, "address", cfg.ListenAddr,
			"max_streams", cfg.MaxStreams, "max_bandwidth_bytes_per_second", cfg.MaxBandwidth,
			"owner_passthrough", cfg.OwnerPassThrough, "trusted_proxies", len(cfg.TrustedProxies))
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

// bandwidth returns the shaper holding lease-path responses to bytesPerSecond, or nil when the
// sharer set no limit.
func bandwidth(bytesPerSecond int64) *limits.Shaper {
	if bytesPerSecond == 0 {
		return nil
	}
	return limits.NewShaper(bytesPerSecond)
}

// issuerKeys returns the keys leases are verified against: the pinned key, or the published key
// set, which is then kept fresh in the background until ctx is done.
func issuerKeys(ctx context.Context, source config.IssuerKeySource, logger *slog.Logger) lease.Keys {
	if source.URL == nil {
		return lease.Pinned(source.Pinned)
	}
	published := lease.NewPublished(source.URL, nil, logger)
	go published.Run(ctx)
	return published
}

// revocations returns the issuer's revocation feed at u, kept fresh in the background until ctx is
// done, or nil when no feed is configured, which only a pinned issuer key allows.
func revocations(ctx context.Context, u *url.URL, logger *slog.Logger) gateway.Revocations {
	if u == nil {
		logger.Warn("no revocation feed is configured; revoked leases are served until they expire")
		return nil
	}
	feed := revocation.NewFeed(u, nil, logger)
	go feed.Run(ctx)
	return feed
}

// ownerGuard returns the guard of the owner pass-through, or nil when the sharer has not enabled
// it.
func ownerGuard(cfg config.Config) *owner.Guard {
	if !cfg.OwnerPassThrough {
		return nil
	}
	return owner.NewGuard(cfg.StashAppAPIKey, cfg.TrustedProxies, nil)
}
