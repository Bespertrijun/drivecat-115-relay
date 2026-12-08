package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Bespertrijun/drivecat-115-relay/internal/api"
	"github.com/Bespertrijun/drivecat-115-relay/internal/config"
	"github.com/Bespertrijun/drivecat-115-relay/internal/hub"
	"github.com/Bespertrijun/drivecat-115-relay/internal/store"
)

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

// A request that is still running when the grace period ends (here: a
// client that never reads a large manifest) has its connection closed, and
// shutdown waits for its handler before returning (i.e. before the store is
// closed), instead of hanging until the handler's own 60 s write deadline.
func TestShutdownForceClosesStuckRequests(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "relay.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	h := hub.New(hub.Options{})
	logs := &syncBuffer{}
	log := slog.New(slog.NewTextHandler(logs, nil))
	srv, err := api.New(api.Options{Config: config.Default(), Store: st, Hub: h, Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{Handler: srv.Handler()}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- httpSrv.Serve(ln) }()
	base := "http://" + ln.Addr().String()

	// A share with a ~2 MiB manifest (~2.8 MB response).
	payload := make([]byte, 2<<20-64)
	_, _ = rand.Read(payload)
	payload[0] = 0x01
	tok := make([]byte, 32)
	_, _ = rand.Read(tok)
	authToken := hex.EncodeToString(tok)
	body, _ := json.Marshal(map[string]any{
		"encrypted_manifest": base64.StdEncoding.EncodeToString(payload), "auth_token": authToken, "ttl_seconds": 0,
	})
	res, err := http.Post(base+"/v1/shares", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var created struct {
		ShareID string `json:"share_id"`
	}
	_ = json.NewDecoder(res.Body).Decode(&created)
	res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d", res.StatusCode)
	}

	// A client that requests the manifest and never reads it.
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.(*net.TCPConn).SetReadBuffer(4096)
	fmt.Fprintf(conn, "GET /v1/shares/%s HTTP/1.1\r\nHost: relay\r\nX-Auth-Token: %s\r\n\r\n", created.ShareID, authToken)
	time.Sleep(500 * time.Millisecond) // the handler is now blocked writing

	const grace, force = 300 * time.Millisecond, 5 * time.Second
	start := time.Now()
	shutdown(log, httpSrv, h, srv, grace, force)
	if d := time.Since(start); d > grace+force-time.Second {
		t.Fatalf("shutdown took %v; stuck connection was not closed", d)
	}
	if !strings.Contains(logs.String(), "closing remaining connections") {
		t.Fatalf("forced close not exercised; logs:\n%s", logs.String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	if err := srv.WaitHandlers(ctx); err != nil {
		t.Fatal("a handler is still running after shutdown returned")
	}
	if err := <-serveErr; err != http.ErrServerClosed {
		t.Fatalf("serve: %v", err)
	}
}
