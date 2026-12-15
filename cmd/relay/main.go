// Command relay runs the DriveCat 115 rapid-share Relay (protocol dc115-v1).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Bespertrijun/drivecat-115-relay/internal/api"
	"github.com/Bespertrijun/drivecat-115-relay/internal/config"
	"github.com/Bespertrijun/drivecat-115-relay/internal/hub"
	"github.com/Bespertrijun/drivecat-115-relay/internal/store"
	"github.com/Bespertrijun/drivecat-115-relay/web"
)

func main() {
	healthcheck := flag.Bool("healthcheck", false, "probe GET /healthz on LISTEN_ADDR and exit 0 if healthy (for container HEALTHCHECK)")
	flag.Parse()

	cfg, err := config.Load(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if *healthcheck {
		os.Exit(probe(cfg.ListenAddr))
	}

	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))
	slog.SetDefault(log)
	if err := run(cfg, log); err != nil {
		log.Error("relay stopped with error", "err", err)
		os.Exit(1)
	}
}

// Shutdown budget: in-flight requests get shutdownGrace to finish; after
// that their connections are closed and handlers get forceGrace to return
// before the database is closed.
const (
	shutdownGrace = 20 * time.Second
	forceGrace    = 5 * time.Second
)

func run(cfg config.Config, log *slog.Logger) error {
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer st.Close()

	h := hub.New(hub.Options{})
	srv, err := api.New(api.Options{Config: cfg, Store: st, Hub: h, Logger: log, Static: web.Static()})
	if err != nil {
		return err
	}

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	bgCtx, bgCancel := context.WithCancel(context.Background())
	bgDone := make(chan struct{})
	go func() { defer close(bgDone); srv.RunBackground(bgCtx) }()

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		bgCancel()
		<-bgDone
		return err
	}
	log.Info("relay listening", "addr", ln.Addr().String(), "db", cfg.DBPath,
		"trust_proxy_header", cfg.TrustProxyHeader, "challenge_timeout", cfg.ChallengeTimeout.String())
	switch cfg.GroupCreateMode() {
	case config.GroupCreateDisabled:
		log.Info("group creation disabled: set GROUP_CREATE_TOKEN (or ALLOW_OPEN_GROUP_CREATE=true) to allow POST /v1/groups")
	case config.GroupCreateOpen:
		log.Warn("group creation is open to anyone (ALLOW_OPEN_GROUP_CREATE=true); it is only rate limited per IP")
	default:
		log.Info("group creation requires the X-Group-Create-Token header")
	}

	serveErr := make(chan error, 1)
	go func() { serveErr <- httpSrv.Serve(ln) }()

	select {
	case <-ctx.Done():
		// Restore default signal handling: a second SIGINT/SIGTERM during
		// the grace period terminates the process instead of being swallowed.
		stop()
		log.Info("shutting down; send the signal again to exit immediately")
	case err := <-serveErr:
		bgCancel()
		<-bgDone
		return err
	}

	shutdown(log, httpSrv, h, srv, shutdownGrace, forceGrace)
	bgCancel()
	<-bgDone
	if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	log.Info("bye")
	return nil
}

// shutdown stops accepting requests, closes provider sockets (pending
// challenges fail fast with 504) and lets in-flight HTTP requests finish
// within grace. Connections still busy after that are closed forcibly, and
// handlers (HTTP and WebSocket) get until grace+force to return, so the
// caller does not close the store underneath a running handler.
func shutdown(log *slog.Logger, httpSrv *http.Server, h *hub.Hub, srv *api.Server, grace, force time.Duration) {
	deadline := time.Now().Add(grace)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	shutdownErr := make(chan error, 1)
	go func() { shutdownErr <- httpSrv.Shutdown(ctx) }()
	h.Close()
	if err := <-shutdownErr; err != nil {
		log.Warn("http shutdown timed out; closing remaining connections", "err", err)
		_ = httpSrv.Close()
	}
	wctx, wcancel := context.WithDeadline(context.Background(), deadline.Add(force))
	defer wcancel()
	if err := srv.WaitHandlers(wctx); err != nil {
		log.Warn("handlers still running at shutdown", "err", err)
	}
}

// probe performs a local health check against the configured listen address.
func probe(listen string) int {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bad LISTEN_ADDR:", err)
		return 1
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "unhealthy:", resp.Status)
		return 1
	}
	return 0
}
