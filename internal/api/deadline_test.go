package api

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// deadlineRecorder records the write deadline set through
// http.ResponseController.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	write time.Time
}

func (d *deadlineRecorder) SetWriteDeadline(t time.Time) error { d.write = t; return nil }
func (d *deadlineRecorder) SetReadDeadline(time.Time) error    { return nil }

func TestWriteDeadlineOnEveryResponse(t *testing.T) {
	e := newEnv(t)
	sh := e.create(0, false)
	h := e.srv.Handler()
	wt := e.srv.writeTimeout

	createBody := fmt.Sprintf(`{"encrypted_manifest":%q,"auth_token":%q,"ttl_seconds":0}`, fakeManifest(100), randHex(64))
	challengeBody := fmt.Sprintf(`{"item_id":"1","start":0,"end":4095,"ts":1,"mac":%q}`, randHex(64))
	cases := []struct {
		method, path, body string
		hdr                []string
		min                time.Duration // the deadline must be at least this far out
	}{
		{"GET", "/", "", nil, wt},
		{"GET", "/s/aB3k9Xm2Qp7Z", "", nil, wt},
		{"GET", "/static/app.mjs", "", nil, wt},
		{"GET", "/static/style.css", "", nil, wt},
		{"GET", "/static/missing.js", "", nil, wt},
		{"GET", "/healthz", "", nil, wt},
		{"GET", "/nope", "", nil, wt},
		{"OPTIONS", "/v1/shares", "", nil, wt},
		{"GET", "/v1/shares/" + sh.ID + "/meta", "", nil, wt},
		{"DELETE", "/v1/shares/" + sh.ID, "", []string{"X-Owner-Secret", "wrong"}, wt},
		{"GET", "/v1/shares/" + sh.ID, "", []string{"X-Auth-Token", sh.AuthToken}, 60 * time.Second},
		{"POST", "/v1/shares", createBody, nil, createReadTimeout + wt},
		{"POST", "/v1/shares/" + sh.ID + "/challenge", challengeBody, []string{"X-Auth-Token", sh.AuthToken}, e.cfg.ChallengeTimeout + 30*time.Second},
		{"GET", "/v1/ws", "", nil, wt}, // not an upgrade request
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			var body io.Reader
			if tc.body != "" {
				body = strings.NewReader(tc.body)
			}
			req := httptest.NewRequest(tc.method, tc.path, body)
			for i := 0; i+1 < len(tc.hdr); i += 2 {
				req.Header.Set(tc.hdr[i], tc.hdr[i+1])
			}
			rec := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			before := time.Now()
			h.ServeHTTP(rec, req)
			if rec.write.IsZero() {
				t.Fatalf("no write deadline set (status %d)", rec.Code)
			}
			if rec.write.Before(before.Add(tc.min)) || rec.write.After(time.Now().Add(tc.min+5*time.Second)) {
				t.Fatalf("write deadline %v from now, want ~%v (status %d)", time.Until(rec.write), tc.min, rec.Code)
			}
		})
	}
}

// With a tiny default write deadline, requests that legitimately take
// longer than it (a slow challenge, a long-lived WebSocket, the next request
// on a keep-alive connection) still work.
func TestShortWriteTimeoutKeepsLongRequestsWorking(t *testing.T) {
	const wt = 300 * time.Millisecond
	e := newEnv(t, func(o *envOpts) { o.opts.WriteTimeout = wt })
	sh := e.create(0, false)
	p := e.dial()
	p.register(sh)
	sha := strings.Repeat("ab", 20)
	p.serve(func(ch map[string]any) any {
		time.Sleep(3 * wt)
		return okReply(sha)(ch)
	})
	r := e.challenge(sh, e.challengeBody("1", 0, 4095))
	expect(t, r, http.StatusOK, "")
	if r.json(t)["sha1"] != sha {
		t.Fatalf("body = %s", r.body)
	}

	// The WebSocket connection outlived the HTTP write deadline.
	q := e.dial()
	time.Sleep(3 * wt)
	q.send(`{"type":"ping"}`)
	q.recv("pong")
	q.register(sh)

	// Keep-alive: a later request on the same connection gets a fresh deadline.
	expect(t, e.do("GET", "/healthz", nil), http.StatusOK, "")
	time.Sleep(3 * wt)
	expect(t, e.do("GET", "/healthz", nil), http.StatusOK, "")
	expect(t, e.do("GET", "/static/app.mjs", nil), http.StatusOK, "")
}

// A client that requests static assets but never reads the responses is
// disconnected once the write deadline passes instead of pinning the
// handler goroutine and socket indefinitely.
func TestSlowReaderIsDisconnected(t *testing.T) {
	const wt = 200 * time.Millisecond
	e := newEnv(t, func(o *envOpts) { o.opts.WriteTimeout = wt })
	name, size := "", 0
	for n, a := range e.srv.assets {
		if len(a.body) > size && n != "index.html" {
			name, size = n, len(a.body)
		}
	}
	const n = 400 // pipelined requests: far more response bytes than socket buffers hold
	total := n * size

	conn, err := net.Dial("tcp", e.ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.(*net.TCPConn).SetReadBuffer(4096)
	var reqs strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&reqs, "GET /static/%s HTTP/1.1\r\nHost: relay\r\n\r\n", name)
	}
	if _, err := io.WriteString(conn, reqs.String()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1 * time.Second) // never read during the write deadline

	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	got, err := io.Copy(io.Discard, conn)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("server kept the connection open (read %d of %d bytes)", got, total)
	}
	if got >= int64(total) {
		t.Fatalf("server wrote all %d bytes to a client that was not reading", got)
	}
}
