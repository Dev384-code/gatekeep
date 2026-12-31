package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Dev384-code/gatekeep/internal/auth"
	"github.com/Dev384-code/gatekeep/internal/config"
	"github.com/Dev384-code/gatekeep/internal/password"
	"github.com/Dev384-code/gatekeep/internal/proxy"
)

func main() {
	path := flag.String("config", "deploy/gatekeep.local.yaml", "configuration path")
	generate := flag.Bool("generate-api-key", false, "print a new API key and its configuration hash, then exit")
	hashPassword := flag.Bool("hash-password", false, "read an admin password from standard input, print its hash, then exit")
	flag.Parse()
	if *hashPassword {
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		hash, err := password.Hash(strings.TrimRight(line, "\r\n"))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(hash)
		return
	}
	if *generate {
		key, hash, err := auth.GenerateAPIKey()
		if err != nil {
			fmt.Fprintln(os.Stderr, "key generation failed:", err)
			os.Exit(1)
		}
		fmt.Printf("key (shown once, give to the client): %s\nsha256 (put in configuration): %s\n", key, hash)
		return
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	c, err := config.Load(*path)
	if err != nil {
		slog.Error("configuration rejected", "error", err)
		os.Exit(1)
	}
	g, err := proxy.New(c)
	if err != nil {
		slog.Error("gateway initialization failed", "error", err)
		os.Exit(1)
	}
	server := func(addr string, h http.Handler) *http.Server {
		return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32768, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	}
	public := server(c.Listen, g)
	admin := server(c.AdminListen, g.Admin())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	g.Reread = func() error {
		next, err := config.Load(*path)
		if err != nil {
			return err
		}
		if err := c.Compatible(next); err != nil {
			return err
		}
		return g.Reload(next)
	}
	go config.Watch(ctx, *path, c, g.Reload)
	failures := make(chan error, 2)
	go func() {
		if c.TLSCert != "" {
			failures <- public.ListenAndServeTLS(c.TLSCert, c.TLSKey)
		} else {
			failures <- public.ListenAndServe()
		}
	}()
	go func() { failures <- admin.ListenAndServe() }()
	slog.Info("gateway started", "listen", c.Listen, "admin", c.AdminListen)
	select {
	case <-ctx.Done():
	case err := <-failures:
		slog.Error("server stopped", "error", err)
	}
	g.StopStreams()
	shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for _, s := range []*http.Server{public, admin} {
		wg.Add(1)
		go func(s *http.Server) {
			defer wg.Done()
			if err := s.Shutdown(shutdown); err != nil {
				slog.Error("shutdown failed", "error", err)
				_ = s.Close()
			}
		}(s)
	}
	wg.Wait()
	g.Close()
}
