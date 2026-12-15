// Package api implements the Relay HTTP API (PROTOCOL.md §4), the provider
// WebSocket endpoint (§5), the background janitor (§6) and serves the
// embedded preview page (§7).
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Bespertrijun/drivecat-115-relay/internal/clock"
	"github.com/Bespertrijun/drivecat-115-relay/internal/config"
	"github.com/Bespertrijun/drivecat-115-relay/internal/hub"
	"github.com/Bespertrijun/drivecat-115-relay/internal/ratelimit"
	"github.com/Bespertrijun/drivecat-115-relay/internal/store"
)

// Error codes (PROTOCOL.md §4).
const (
	errInvalidRequest   = "invalid_request"
	errInvalidRange     = "invalid_range"
	errTooLarge         = "too_large"
	errRateLimited      = "rate_limited"
	errShareNotFound    = "share_not_found"
	errInvalidAuthToken = "invalid_auth_token"
	errTooManyAttempts  = "too_many_attempts"
	errShareOffline     = "share_offline"
	errProviderBusy     = "provider_busy"
	errLimitExceeded    = "share_limit_exceeded"
	errChallengeReject  = "challenge_rejected"
	errItemNotFound     = "item_not_found"
	errProviderError    = "provider_error"
	errChallengeTimeout = "challenge_timeout"
	errNotFound         = "not_found"
	errMethodNotAllowed = "method_not_allowed"
	errInternal         = "internal_error"
)

const (
	smallBodyLimit = 16 << 10 // every request body except POST /v1/shares
	wsFrameLimit   = 64 << 10
)

// Options configures a Server. Zero durations select the PROTOCOL.md defaults.
type Options struct {
	Config config.Config
	Store  *store.Store
	Hub    *hub.Hub
	Logger *slog.Logger
	Now    clock.Func // wall clock for expiry/GC/rate windows; default time.Now
	Static fs.FS      // preview page assets (index.html, app.mjs, dc115.mjs, style.css)

	PingInterval   time.Duration // WebSocket ping period (30s)
	IdleTimeout    time.Duration // disconnect after no inbound frame (60s)
	WSWriteTimeout time.Duration // per-frame write timeout (10s)
	GCInterval     time.Duration // janitor period (10m)
	WriteTimeout   time.Duration // default HTTP response write deadline (30s)

	GroupHub *hub.GroupHub // group routing layer over Hub; created from Config when nil
}

// Server holds the Relay state shared by all handlers.
type Server struct {
	cfg   config.Config
	store *store.Store
	hub   *hub.Hub
	log   *slog.Logger
	now   clock.Func

	createLimit *ratelimit.Window
	apiLimit    *ratelimit.Buckets
	authFails   *ratelimit.Window
	wsConns     *ratelimit.Counter

	assets map[string]*asset

	pingInterval   time.Duration
	idleTimeout    time.Duration
	wsWriteTimeout time.Duration
	gcInterval     time.Duration
	writeTimeout   time.Duration

	wsWG     sync.WaitGroup
	inflight inflight

	groups *groupAPI // /v1/groups/* and WebSocket group frames
}

// New builds a Server.
func New(o Options) (*Server, error) {
	if o.Store == nil || o.Hub == nil {
		return nil, errors.New("api: store and hub are required")
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if o.Now == nil {
		o.Now = clock.Real
	}
	s := &Server{
		cfg:            o.Config,
		store:          o.Store,
		hub:            o.Hub,
		log:            o.Logger,
		now:            o.Now,
		createLimit:    ratelimit.NewWindow(o.Config.RateCreatePerHr, time.Hour, o.Now),
		apiLimit:       ratelimit.NewBuckets(o.Config.RateAPIPerSec, o.Config.RateAPIBurst, o.Now),
		authFails:      ratelimit.NewWindow(o.Config.AuthFailPerHour, time.Hour, o.Now),
		wsConns:        ratelimit.NewCounter(o.Config.MaxWSPerIP),
		pingInterval:   orDefault(o.PingInterval, 30*time.Second),
		idleTimeout:    orDefault(o.IdleTimeout, 60*time.Second),
		wsWriteTimeout: orDefault(o.WSWriteTimeout, 10*time.Second),
		gcInterval:     orDefault(o.GCInterval, 10*time.Minute),
		writeTimeout:   orDefault(o.WriteTimeout, 30*time.Second),
	}
	if o.Static != nil {
		assets, err := loadAssets(o.Static)
		if err != nil {
			return nil, err
		}
		s.assets = assets
	}
	groups, err := newGroupAPI(s, o.GroupHub)
	if err != nil {
		return nil, err
	}
	s.groups = groups
	return s, nil
}

func orDefault(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

// Handler returns the root HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/shares", s.routeShares)
	mux.HandleFunc("/v1/shares/{id}", s.routeShare)
	mux.HandleFunc("/v1/shares/{id}/meta", s.routeMeta)
	mux.HandleFunc("/v1/shares/{id}/challenge", s.routeChallenge)
	mux.HandleFunc("/v1/ws", s.handleWS)
	s.groups.registerGroupRoutes(mux)
	s.groups.registerPostRoutes(mux)
	mux.HandleFunc("/v1/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, errNotFound, "")
	})
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /{$}", s.handlePage)
	mux.HandleFunc("GET /s/{id}", s.handlePage)
	mux.HandleFunc("GET /s/{id}/{$}", s.handlePage)
	mux.HandleFunc("GET /g/{gid}", s.handleGroupPage)
	mux.HandleFunc("GET /g/{gid}/{$}", s.handleGroupPage)
	mux.HandleFunc("GET /static/{file}", s.handleStatic)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, errNotFound, "")
	})
	return s.middleware(mux)
}

type ctxKey int

const ipKey ctxKey = 0

func ipFrom(r *http.Request) string {
	ip, _ := r.Context().Value(ipKey).(string)
	return ip
}

// middleware applies the default write deadline, logging, panic recovery,
// CORS and the per-IP rate limits, and tracks running handlers.
func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.inflight.add()
		defer s.inflight.done()
		start := time.Now()
		// Every response gets a write deadline, so a client that stops
		// reading cannot pin a goroutine and socket indefinitely (the
		// http.Server has no WriteTimeout). Handlers that legitimately need
		// longer (create, manifest, challenge) extend it; a WebSocket
		// upgrade is unaffected because hijacking clears the deadlines.
		_ = http.NewResponseController(w).SetWriteDeadline(start.Add(s.writeTimeout))
		ip := s.clientIP(r)
		r = r.WithContext(context.WithValue(r.Context(), ipKey, ip))
		sw := &statusWriter{ResponseWriter: w}

		defer func() {
			if p := recover(); p != nil {
				if p == http.ErrAbortHandler {
					panic(p)
				}
				s.log.Error("panic in handler", "method", r.Method, "path", r.URL.Path, "panic", fmt.Sprint(p))
				if sw.status == 0 {
					writeError(sw, http.StatusInternalServerError, errInternal, "")
				}
			}
			level := slog.LevelInfo
			if r.URL.Path == "/healthz" || strings.HasPrefix(r.URL.Path, "/static/") || r.Method == http.MethodOptions {
				level = slog.LevelDebug
			}
			// Only method, path, status and timing are logged: never headers,
			// bodies or query strings (they may carry tokens or secrets).
			s.log.LogAttrs(r.Context(), level, "http",
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path),
				slog.Int("status", sw.code()),
				slog.String("ip", ip),
				slog.Float64("dur_ms", float64(time.Since(start).Microseconds())/1000),
			)
		}()

		isAPI := strings.HasPrefix(r.URL.Path, "/v1/")
		if isAPI || r.URL.Path == "/healthz" {
			h := sw.Header()
			h.Set("Access-Control-Allow-Origin", "*")
			h.Set("Access-Control-Allow-Headers", "Content-Type, X-Auth-Token, X-Owner-Secret")
			h.Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
			h.Set("Access-Control-Max-Age", "86400")
		}
		if isAPI {
			h := sw.Header()
			h.Set("Cache-Control", "no-store")
			h.Set("X-Content-Type-Options", "nosniff")
			if r.Method == http.MethodOptions {
				// CORS preflight: answered statically and not rate limited, so
				// browsers never see an opaque CORS failure caused by a 429.
				sw.WriteHeader(http.StatusNoContent)
				return
			}
			if r.Method == http.MethodPost && r.URL.Path == "/v1/shares" {
				if ok, retry := s.createLimit.Allow(ip); !ok {
					writeRetry(sw, retry, errRateLimited, "too many shares created from this address")
					return
				}
			} else if ok, retry := s.apiLimit.Allow(ip); !ok {
				writeRetry(sw, retry, errRateLimited, "")
				return
			}
		}
		next.ServeHTTP(sw, r)
	})
}

// clientIP returns the rate-limit key for the request: the TCP peer, or the
// configured proxy header. IPv6 addresses are grouped by /64.
func (s *Server) clientIP(r *http.Request) string {
	if h := s.cfg.TrustProxyHeader; h != "" {
		if vals := r.Header.Values(h); len(vals) > 0 {
			// Only the right-most entry was written by the trusted proxy in
			// front of us; everything to its left is client-controlled. A
			// proxy may add its own header line instead of extending the
			// client's (HAProxy does), so all lines are joined first. If the
			// right-most entry is unusable we fall back to the TCP peer (the
			// proxy itself) and never to an entry further left.
			v := strings.Join(vals, ",")
			if i := strings.LastIndexByte(v, ','); i >= 0 {
				v = v[i+1:]
			}
			if addr, ok := parseForwardedAddr(strings.TrimSpace(v)); ok {
				return ipKeyOf(addr)
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return ipKeyOf(addr)
	}
	return host
}

// parseForwardedAddr parses an address from a proxy header entry, allowing a
// port ("203.0.113.9:4711", "[2001:db8::1]:4711") as some proxies add one.
func parseForwardedAddr(v string) (netip.Addr, bool) {
	if addr, err := netip.ParseAddr(v); err == nil {
		return addr, true
	}
	if ap, err := netip.ParseAddrPort(v); err == nil {
		return ap.Addr(), true
	}
	return netip.Addr{}, false
}

func ipKeyOf(addr netip.Addr) string {
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.String()
	}
	p, _ := addr.Prefix(64)
	return p.String()
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController and the WebSocket hijack reach the
// underlying writer.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusWriter) code() int {
	if w.status == 0 {
		return http.StatusOK
	}
	return w.status
}

type errorBody struct {
	Error   string `json:"error"`
	Message string `json:"message,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, errorBody{Error: code, Message: msg})
}

func writeRetry(w http.ResponseWriter, retry time.Duration, code, msg string) {
	secs := int((retry + time.Second - 1) / time.Second)
	w.Header().Set("Retry-After", strconv.Itoa(max(secs, 1)))
	writeError(w, http.StatusTooManyRequests, code, msg)
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow+", OPTIONS")
	writeError(w, http.StatusMethodNotAllowed, errMethodNotAllowed, "")
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	n := s.hub.ConnCount()
	if err := s.store.Ping(ctx); err != nil {
		s.log.Error("health check: database unavailable", "err", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "error", "online_connections": n})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "online_connections": n})
}

// PruneLimiters drops idle rate-limiter state.
func (s *Server) PruneLimiters() {
	s.createLimit.Prune()
	s.apiLimit.Prune()
	s.authFails.Prune()
	s.groups.prune()
}

// CollectGarbage runs one §6 cleanup pass: refreshes last_active_at of shares
// that currently have providers online, deletes expired and dead shares, and
// drops their Hub routes. It returns the number of deleted shares.
func (s *Server) CollectGarbage(ctx context.Context) (int, error) {
	now := s.now().Unix()
	if online := s.hub.OnlineShareIDs(); len(online) > 0 {
		missing, err := s.store.TouchMany(ctx, online, now)
		if err != nil {
			return 0, fmt.Errorf("refresh online shares: %w", err)
		}
		s.hub.DropShares(missing...) // routes left behind by a delete/claim race
	}
	deadBefore := now - int64(s.cfg.DeadShareTTL/time.Second)
	ids, err := s.store.GC(ctx, now, deadBefore)
	if err != nil {
		return 0, err
	}
	s.hub.DropShares(ids...)
	gst, err := s.store.GCGroups(ctx, now)
	if err != nil {
		return len(ids), fmt.Errorf("group gc: %w", err)
	}
	if gst.GroupTombstones+gst.PostTombstones+gst.BindCodes > 0 {
		s.log.Info("gc removed group records", "group_tombstones", gst.GroupTombstones,
			"post_tombstones", gst.PostTombstones, "bind_codes", gst.BindCodes)
	}
	return len(ids), nil
}

// RunBackground runs the janitor (GC every GCInterval, immediately at start)
// and rate-limiter pruning until ctx is cancelled.
func (s *Server) RunBackground(ctx context.Context) {
	gc := time.NewTicker(s.gcInterval)
	defer gc.Stop()
	prune := time.NewTicker(time.Minute)
	defer prune.Stop()
	runGC := func() {
		n, err := s.CollectGarbage(ctx)
		switch {
		case err != nil && ctx.Err() == nil:
			s.log.Error("gc failed", "err", err)
		case n > 0:
			s.log.Info("gc removed shares", "count", n)
		}
	}
	runGC()
	for {
		select {
		case <-ctx.Done():
			return
		case <-gc.C:
			runGC()
		case <-prune.C:
			s.PruneLimiters()
		}
	}
}

// inflight counts running handlers. Unlike a sync.WaitGroup it tolerates a
// request starting while someone waits.
type inflight struct {
	mu   sync.Mutex
	n    int
	zero chan struct{} // closed when n drops to 0
}

func (f *inflight) add() {
	f.mu.Lock()
	if f.n == 0 {
		f.zero = make(chan struct{})
	}
	f.n++
	f.mu.Unlock()
}

func (f *inflight) done() {
	f.mu.Lock()
	f.n--
	if f.n == 0 {
		close(f.zero)
	}
	f.mu.Unlock()
}

// WaitHandlers waits until no HTTP or WebSocket handler is running. Call it
// after http.Server.Shutdown/Close and Hub.Close, before closing the store.
func (s *Server) WaitHandlers(ctx context.Context) error {
	s.inflight.mu.Lock()
	n, zero := s.inflight.n, s.inflight.zero
	s.inflight.mu.Unlock()
	if n == 0 {
		return nil
	}
	select {
	case <-zero:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// WaitWebSockets waits for WebSocket handlers to finish (after Hub.Close).
func (s *Server) WaitWebSockets(ctx context.Context) error {
	done := make(chan struct{})
	go func() { s.wsWG.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
