package config

import (
	"context"
	"crypto/sha256"
	"log/slog"
	"os"
	"time"
)

// Watch publishes validated route changes. Listener, TLS and data_dir changes require restart.
func Watch(ctx context.Context, path string, initial *Config, apply func(*Config) error) {
	previous, err := os.ReadFile(path)
	if err != nil {
		slog.Error("config watcher unavailable")
		return
	}
	hash := sha256.Sum256(previous)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			data, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			nextHash := sha256.Sum256(data)
			if nextHash == hash {
				continue
			}
			hash = nextHash
			next, err := Load(path)
			if err != nil {
				slog.Error("config reload rejected", "error", err)
				continue
			}
			if next.Listen != initial.Listen || next.AdminListen != initial.AdminListen || next.TLSCert != initial.TLSCert || next.TLSKey != initial.TLSKey || next.DataDir != initial.DataDir {
				slog.Error("config reload rejected: listener, TLS or data_dir changes require restart")
				continue
			}
			if err = apply(next); err != nil {
				slog.Error("config reload rejected", "error", err)
				continue
			}
			slog.Info("configuration reloaded")
		}
	}
}
