// SPDX-License-Identifier: AGPL-3.0-or-later
// Part of docker-registry-ui (fork with Trivy scanning).

// Command scanner scans the images of a Docker registry with Trivy on a
// schedule and serves the results to Docker Registry UI.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

type Config struct {
	Listen      string
	RegistryURL string
	Username    string
	Password    string
	TrivyBin    string
	TrivyServer string
	TrivyToken  string
	DataDir     string
	CacheDir    string
	ScanTimeout time.Duration
	StartDelay  time.Duration
	TrivyWait   time.Duration
	Defaults    Settings
}

func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if n, err := strconv.Atoi(env(key, "")); err == nil {
		return n
	}
	return def
}

func envBool(key string, def bool) bool {
	if b, err := strconv.ParseBool(env(key, "")); err == nil {
		return b
	}
	return def
}

func envDuration(key string, def time.Duration) time.Duration {
	if d, err := time.ParseDuration(env(key, "")); err == nil {
		return d
	}
	return def
}

func loadConfig() Config {
	data := env("DATA_DIR", "/data")
	return Config{
		Listen:      env("LISTEN", ":8080"),
		RegistryURL: env("REGISTRY_URL", "http://registry:5000"),
		Username:    env("REGISTRY_USERNAME", ""),
		Password:    env("REGISTRY_PASSWORD", ""),
		TrivyBin:    env("TRIVY_BIN", "trivy"),
		TrivyServer: env("TRIVY_SERVER", ""),
		TrivyToken:  env("TRIVY_SERVER_TOKEN", ""),
		DataDir:     data,
		CacheDir:    env("TRIVY_CACHE_DIR", filepath.Join(data, "trivy-cache")),
		ScanTimeout: envDuration("SCAN_TIMEOUT", 15*time.Minute),
		StartDelay:  envDuration("SCAN_START_DELAY", time.Minute),
		TrivyWait:   envDuration("TRIVY_WAIT", 15*time.Minute),
		Defaults: Settings{
			Enabled:         envBool("SCAN_ENABLED", true),
			IntervalMinutes: envInt("SCAN_INTERVAL_MINUTES", 360),
			IgnoreUnfixed:   envBool("SCAN_IGNORE_UNFIXED", false),
		},
	}
}

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	cfg := loadConfig()
	if err := os.MkdirAll(cfg.CacheDir, 0o755); err != nil {
		log.Error("create data dir", "err", err)
		os.Exit(1)
	}
	store, err := OpenStore(filepath.Join(cfg.DataDir, "scanner.db"))
	if err != nil {
		log.Error("open store", "err", err)
		os.Exit(1)
	}
	if err := store.AbandonOpenRuns(); err != nil {
		log.Warn("close interrupted runs", "err", err)
	}
	registry := NewRegistry(cfg.RegistryURL, cfg.Username, cfg.Password)
	scanner := NewScanner(cfg, store, registry, log)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go scanner.Run(ctx)

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           NewAPI(cfg, store, registry, scanner, log).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	log.Info("scanner listening", "addr", cfg.Listen, "registry", cfg.RegistryURL, "trivy_server", cfg.TrivyServer)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("http server", "err", err)
		os.Exit(1)
	}
}
