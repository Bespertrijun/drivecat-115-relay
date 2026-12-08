package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/Bespertrijun/drivecat-115-relay/internal/clock"
	"github.com/Bespertrijun/drivecat-115-relay/internal/config"
	"github.com/Bespertrijun/drivecat-115-relay/internal/hub"
	"github.com/Bespertrijun/drivecat-115-relay/internal/store"
	"github.com/Bespertrijun/drivecat-115-relay/web"
)

var t0 = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type env struct {
	t     *testing.T
	clk   *clock.Fake
	cfg   config.Config
	srv   *Server
	hub   *hub.Hub
	store *store.Store
	ts    *httptest.Server
	logs  *syncBuffer
}

type envOpts struct {
	cfg  config.Config
	hub  hub.Options
	opts Options
}

// newEnv starts a Relay on httptest with a fake clock. Rate limits are
// relaxed by default; tests override what they exercise. Client IPs are
// taken from X-Real-IP so tests can impersonate several addresses.
func newEnv(t *testing.T, mods ...func(*envOpts)) *env {
	t.Helper()
	eo := &envOpts{cfg: config.Default()}
	eo.cfg.RateAPIPerSec = 1e6
	eo.cfg.RateAPIBurst = 1e6
	eo.cfg.RateCreatePerHr = 1e6
	eo.cfg.MaxWSPerIP = 1000
	eo.cfg.TrustProxyHeader = "X-Real-Ip"
	eo.cfg.ChallengeTimeout = 3 * time.Second
	for _, m := range mods {
		m(eo)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "relay.db"))
	if err != nil {
		t.Fatal(err)
	}
	clk := clock.NewFake(t0)
	h := hub.New(eo.hub)
	logs := &syncBuffer{}
	o := eo.opts
	o.Config = eo.cfg
	o.Store = st
	o.Hub = h
	o.Now = clk.Now
	o.Logger = slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	o.Static = web.Static()
	srv, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	e := &env{t: t, clk: clk, cfg: eo.cfg, srv: srv, hub: h, store: st, ts: ts, logs: logs}
	t.Cleanup(func() {
		h.Close()
		ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.WaitWebSockets(ctx)
		st.Close()
	})
	return e
}

type resp struct {
	status int
	header http.Header
	body   []byte
}

func (r resp) json(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.body, &m); err != nil {
		t.Fatalf("response is not JSON (%d): %q", r.status, r.body)
	}
	return m
}

func (r resp) errCode(t *testing.T) string {
	t.Helper()
	code, _ := r.json(t)["error"].(string)
	return code
}

// do sends a request. body may be nil, string, []byte or a JSON-marshalable value.
// Headers are given as "Key", "value" pairs.
func (e *env) do(method, path string, body any, hdr ...string) resp {
	e.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	case []byte:
		rd = bytes.NewReader(b)
	default:
		j, err := json.Marshal(b)
		if err != nil {
			e.t.Fatal(err)
		}
		rd = bytes.NewReader(j)
	}
	req, err := http.NewRequest(method, e.ts.URL+path, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := e.ts.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return resp{status: res.StatusCode, header: res.Header, body: b}
}

func expect(t *testing.T, r resp, status int, code string) {
	t.Helper()
	if r.status != status {
		t.Fatalf("status = %d, want %d (body %s)", r.status, status, r.body)
	}
	if code != "" {
		if got := r.errCode(t); got != code {
			t.Fatalf("error = %q, want %q (body %s)", got, code, r.body)
		}
	}
}

func randHex(n int) string {
	b := make([]byte, n/2)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// fakeManifest returns a structurally valid encrypted_manifest (base64).
func fakeManifest(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	b[0] = 0x01
	return base64.StdEncoding.EncodeToString(b)
}

type share struct {
	ID          string
	OwnerSecret string
	AuthToken   string
	Manifest    string
	ExpireAt    *float64
}

func (e *env) create(ttl int64, hasPwd bool) share {
	e.t.Helper()
	sh := share{AuthToken: randHex(64), Manifest: fakeManifest(200)}
	r := e.do("POST", "/v1/shares", map[string]any{
		"encrypted_manifest": sh.Manifest, "auth_token": sh.AuthToken, "ttl_seconds": ttl, "has_pwd": hasPwd,
	})
	expect(e.t, r, http.StatusCreated, "")
	m := r.json(e.t)
	sh.ID, _ = m["share_id"].(string)
	sh.OwnerSecret, _ = m["owner_secret"].(string)
	if v, ok := m["expire_at"].(float64); ok {
		sh.ExpireAt = &v
	}
	return sh
}

func (e *env) challengeBody(item string, start, end int64) map[string]any {
	return map[string]any{"item_id": item, "start": start, "end": end, "ts": e.clk.Now().Unix(), "mac": randHex(64)}
}

func (e *env) challenge(sh share, body any, hdr ...string) resp {
	e.t.Helper()
	return e.do("POST", "/v1/shares/"+sh.ID+"/challenge", body, append([]string{"X-Auth-Token", sh.AuthToken}, hdr...)...)
}

// ---- WebSocket test client ----

type wsClient struct {
	t      *testing.T
	c      *websocket.Conn
	frames chan map[string]any
	closed chan struct{}
	err    error
}

func (e *env) dial(hdr ...string) *wsClient {
	e.t.Helper()
	c, err := e.tryDial(hdr...)
	if err != nil {
		e.t.Fatalf("dial: %v", err)
	}
	return c
}

func (e *env) tryDial(hdr ...string) (*wsClient, error) {
	h := http.Header{}
	for i := 0; i+1 < len(hdr); i += 2 {
		h.Set(hdr[i], hdr[i+1])
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, res, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(e.ts.URL, "http")+"/v1/ws", &websocket.DialOptions{HTTPHeader: h})
	if err != nil {
		if res != nil {
			return nil, &dialError{status: res.StatusCode, err: err}
		}
		return nil, err
	}
	wc := &wsClient{t: e.t, c: c, frames: make(chan map[string]any, 1024), closed: make(chan struct{})}
	go wc.readLoop()
	e.t.Cleanup(func() { c.CloseNow() })
	return wc, nil
}

type dialError struct {
	status int
	err    error
}

func (d *dialError) Error() string { return d.err.Error() }

func (w *wsClient) readLoop() {
	defer close(w.closed)
	for {
		_, data, err := w.c.Read(context.Background())
		if err != nil {
			w.err = err
			return
		}
		var m map[string]any
		if json.Unmarshal(data, &m) == nil {
			w.frames <- m
		}
	}
}

func (w *wsClient) send(v any) {
	w.t.Helper()
	var b []byte
	switch x := v.(type) {
	case string:
		b = []byte(x)
	case []byte:
		b = x
	default:
		b, _ = json.Marshal(v)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := w.c.Write(ctx, websocket.MessageText, b); err != nil {
		w.t.Fatalf("ws write: %v", err)
	}
}

// recv waits for the next frame of the given type (others are skipped).
func (w *wsClient) recv(typ string) map[string]any {
	w.t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case m := <-w.frames:
			if m["type"] == typ {
				return m
			}
		case <-w.closed:
			w.t.Fatalf("connection closed while waiting for %q: %v", typ, w.err)
		case <-timeout:
			w.t.Fatalf("timeout waiting for %q frame", typ)
		}
	}
}

func (w *wsClient) register(shares ...share) map[string]any {
	w.t.Helper()
	list := make([]map[string]string, 0, len(shares))
	for _, s := range shares {
		list = append(list, map[string]string{"share_id": s.ID, "owner_secret": s.OwnerSecret})
	}
	w.send(map[string]any{"type": "register", "shares": list})
	return w.recv("register_ack")
}

func (w *wsClient) close() { _ = w.c.Close(websocket.StatusNormalClosure, "") }

// serve answers every challenge with reply(challenge); a nil reply is not sent.
// Received challenges are forwarded to the returned channel.
func (w *wsClient) serve(reply func(ch map[string]any) any) <-chan map[string]any {
	got := make(chan map[string]any, 100)
	go func() {
		for {
			select {
			case m := <-w.frames:
				if m["type"] != "challenge" {
					continue
				}
				got <- m
				if r := reply(m); r != nil {
					b, ok := r.([]byte)
					if !ok {
						b, _ = json.Marshal(r)
					}
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					_ = w.c.Write(ctx, websocket.MessageText, b)
					cancel()
				}
			case <-w.closed:
				return
			}
		}
	}()
	return got
}

func okReply(sha string) func(map[string]any) any {
	return func(ch map[string]any) any {
		return map[string]any{"type": "challenge_result", "req_id": ch["req_id"], "ok": true, "sha1": sha}
	}
}

// waitFor polls cond until it holds or the deadline passes.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
