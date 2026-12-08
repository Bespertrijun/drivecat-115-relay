package api

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestGarbageCollection(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	shortTTL := e.create(3600, false) // expires t0+1h
	longTTL := e.create(7200, false)  // expires t0+2h
	idle := e.create(0, false)        // long-term, never used again
	online := e.create(0, false)      // long-term, provider stays connected
	used := e.create(0, false)        // long-term, manifest fetched later

	p := e.dial()
	p.register(shortTTL, online)

	// Nothing to collect yet.
	if n, err := e.srv.CollectGarbage(ctx); err != nil || n != 0 {
		t.Fatalf("gc = %d, %v", n, err)
	}

	// Expired share: removed from DB and from the hub.
	e.clk.Advance(time.Hour)
	if n, err := e.srv.CollectGarbage(ctx); err != nil || n != 1 {
		t.Fatalf("gc after 1h = %d, %v", n, err)
	}
	if e.hub.Online(shortTTL.ID) != 0 {
		t.Fatal("GC must drop hub routes of collected shares")
	}
	if e.hub.Online(online.ID) != 1 || e.hub.ConnCount() != 1 {
		t.Fatal("GC must keep other routes and the connection")
	}
	expect(t, e.do("GET", "/v1/shares/"+shortTTL.ID+"/meta", nil), http.StatusNotFound, "share_not_found")
	expect(t, e.do("GET", "/v1/shares/"+longTTL.ID+"/meta", nil), http.StatusOK, "")

	// Day 29: fetching the manifest refreshes last_active_at of "used".
	e.clk.Set(t0.Add(29 * 24 * time.Hour))
	expect(t, e.do("GET", "/v1/shares/"+used.ID, nil, "X-Auth-Token", used.AuthToken), http.StatusOK, "")

	// Day 30 since creation: "idle" is dead; "online" survives because its
	// provider is connected; "used" was active a day ago; longTTL expired.
	e.clk.Set(t0.Add(30 * 24 * time.Hour))
	if n, err := e.srv.CollectGarbage(ctx); err != nil || n != 2 {
		t.Fatalf("gc after 30d = %d, %v", n, err)
	}
	for _, sh := range []share{idle, longTTL} {
		expect(t, e.do("GET", "/v1/shares/"+sh.ID+"/meta", nil), http.StatusNotFound, "share_not_found")
	}
	for _, sh := range []share{online, used} {
		expect(t, e.do("GET", "/v1/shares/"+sh.ID+"/meta", nil), http.StatusOK, "")
	}

	// Once the provider leaves, "online" dies 30 days after its last activity.
	p.close()
	waitFor(t, "provider gone", func() bool { return e.hub.ConnCount() == 0 })
	e.clk.Set(t0.Add(60*24*time.Hour - time.Second))
	if n, _ := e.srv.CollectGarbage(ctx); n != 1 { // "used" (last active day 29)
		t.Fatalf("gc = %d, want 1", n)
	}
	e.clk.Set(t0.Add(60 * 24 * time.Hour))
	if n, _ := e.srv.CollectGarbage(ctx); n != 1 { // "online" (touched by GC on day 30)
		t.Fatalf("gc = %d, want 1", n)
	}
	if c, _ := e.store.Count(ctx); c != 0 {
		t.Fatalf("rows left: %d", c)
	}
}

func TestDeadShareTTLIsConfigurable(t *testing.T) {
	e := newEnv(t, func(o *envOpts) { o.cfg.DeadShareTTL = 24 * time.Hour })
	sh := e.create(0, false)
	e.clk.Advance(24*time.Hour - time.Second)
	if n, _ := e.srv.CollectGarbage(context.Background()); n != 0 {
		t.Fatal("collected too early")
	}
	e.clk.Advance(time.Second)
	if n, _ := e.srv.CollectGarbage(context.Background()); n != 1 {
		t.Fatal("not collected")
	}
	expect(t, e.do("GET", "/v1/shares/"+sh.ID+"/meta", nil), http.StatusNotFound, "share_not_found")
}

func TestRunBackgroundCollectsImmediately(t *testing.T) {
	e := newEnv(t, func(o *envOpts) { o.opts.GCInterval = 20 * time.Millisecond })
	a := e.create(3600, false)
	e.clk.Advance(time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); e.srv.RunBackground(ctx) }()
	waitFor(t, "background gc", func() bool { n, _ := e.store.Count(context.Background()); return n == 0 })
	b := e.create(3600, false)
	e.clk.Advance(time.Hour)
	waitFor(t, "periodic gc", func() bool { n, _ := e.store.Count(context.Background()); return n == 0 })
	cancel()
	<-done
	_, _ = a, b
}

func TestPreviewPage(t *testing.T) {
	e := newEnv(t)
	for _, path := range []string{"/s/aB3k9Xm2Qp7Z", "/s/aB3k9Xm2Qp7Z/", "/"} {
		r := e.do("GET", path, nil)
		if r.status != http.StatusOK {
			t.Fatalf("%s: status %d", path, r.status)
		}
		h := r.header
		if h.Get("Content-Type") != "text/html; charset=utf-8" ||
			h.Get("Cache-Control") != "public, max-age=300" ||
			h.Get("Referrer-Policy") != "no-referrer" ||
			h.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%s: headers %v", path, h)
		}
		csp := h.Get("Content-Security-Policy")
		for _, want := range []string{"default-src 'self'", "script-src 'self'", "style-src 'self'", "connect-src 'self'", "frame-ancestors 'none'"} {
			if !strings.Contains(csp, want) {
				t.Fatalf("CSP %q lacks %q", csp, want)
			}
		}
		if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") || strings.Contains(csp, "*") {
			t.Fatalf("CSP too permissive: %q", csp)
		}
	}
	html := string(e.do("GET", "/s/aB3k9Xm2Qp7Z", nil).body)

	// CSP compliance: no inline scripts, handlers or styles; no external URLs.
	scriptTag := regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)
	scripts := scriptTag.FindAllStringSubmatch(html, -1)
	if len(scripts) == 0 {
		t.Fatal("no script tag")
	}
	for _, m := range scripts {
		if !strings.Contains(m[1], `src="/static/`) || strings.TrimSpace(m[2]) != "" {
			t.Fatalf("inline or foreign script: %q", m[0])
		}
	}
	for _, bad := range []*regexp.Regexp{
		regexp.MustCompile(`(?i)\son[a-z]+\s*=`),
		regexp.MustCompile(`(?i)\sstyle\s*=`),
		regexp.MustCompile(`(?i)<style`),
		regexp.MustCompile(`(?i)(src|href)\s*=\s*"(https?:)?//`),
		regexp.MustCompile(`(?i)javascript:`),
	} {
		if loc := bad.FindStringIndex(html); loc != nil {
			t.Fatalf("CSP-unsafe markup %q", html[loc[0]:min(loc[1]+40, len(html))])
		}
	}

	for _, asset := range []struct{ path, ctype string }{
		{"/static/app.mjs", "text/javascript; charset=utf-8"},
		{"/static/dc115.mjs", "text/javascript; charset=utf-8"},
		{"/static/style.css", "text/css; charset=utf-8"},
	} {
		r := e.do("GET", asset.path, nil)
		if r.status != http.StatusOK || r.header.Get("Content-Type") != asset.ctype ||
			r.header.Get("X-Content-Type-Options") != "nosniff" || r.header.Get("Content-Security-Policy") == "" {
			t.Fatalf("%s: %d %v", asset.path, r.status, r.header)
		}
		if asset.path == "/static/style.css" && regexp.MustCompile(`(?i)url\(|@import`).Match(r.body) {
			t.Fatal("stylesheet must not load resources")
		}
		// ETag revalidation
		etag := r.header.Get("ETag")
		r2 := e.do("GET", asset.path, nil, "If-None-Match", etag)
		if etag == "" || r2.status != http.StatusNotModified {
			t.Fatalf("%s: etag %q revalidation %d", asset.path, etag, r2.status)
		}
	}
	app := string(e.do("GET", "/static/app.mjs", nil).body)
	if strings.Contains(app, "innerHTML") || strings.Contains(app, "insertAdjacentHTML") || strings.Contains(app, "eval(") {
		t.Fatal("app.mjs must only use textContent for untrusted data")
	}
	expect(t, e.do("GET", "/static/nope.js", nil), http.StatusNotFound, "not_found")
	expect(t, e.do("GET", "/static/index.html", nil), http.StatusNotFound, "not_found")
	expect(t, e.do("GET", "/s/aB3k9Xm2Qp7Z/extra", nil), http.StatusNotFound, "not_found")
	expect(t, e.do("GET", "/favicon.ico", nil), http.StatusNotFound, "not_found")
}

func TestNoSecretsInLogs(t *testing.T) {
	e := newEnv(t)
	sh := e.create(0, true)
	expect(t, e.do("GET", "/v1/shares/"+sh.ID, nil, "X-Auth-Token", sh.AuthToken), http.StatusOK, "")
	expect(t, e.do("GET", "/v1/shares/"+sh.ID, nil, "X-Auth-Token", strings.Repeat("e", 64)), http.StatusForbidden, "")
	p := e.dial()
	p.register(sh)
	p.register(share{ID: sh.ID, OwnerSecret: "wrong-owner-secret-value"})
	p.serve(okReply(strings.Repeat("ab", 20)))
	body := e.challengeBody("1", 0, 4095)
	mac := body["mac"].(string)
	expect(t, e.challenge(sh, body), http.StatusOK, "")
	expect(t, e.do("DELETE", "/v1/shares/"+sh.ID, nil, "X-Owner-Secret", sh.OwnerSecret), http.StatusNoContent, "")
	p.close()
	waitFor(t, "disconnect logged", func() bool { return strings.Contains(e.logs.String(), "provider disconnected") })

	logs := e.logs.String()
	if !strings.Contains(logs, sh.ID) {
		t.Fatal("expected share ids in logs (sanity check)")
	}
	for name, secret := range map[string]string{
		"owner_secret":       sh.OwnerSecret,
		"wrong owner_secret": "wrong-owner-secret-value",
		"owner_secret hash":  hashSecret(sh.OwnerSecret),
		"auth_token":         sh.AuthToken,
		"wrong auth_token":   strings.Repeat("e", 64),
		"mac":                mac,
		"manifest":           sh.Manifest[:40],
	} {
		if strings.Contains(logs, secret) {
			t.Errorf("%s leaked into logs", name)
		}
	}
}
