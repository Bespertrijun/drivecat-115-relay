package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

type vectorFile struct {
	KDF []struct {
		AuthToken string `json:"auth_token"`
	} `json:"kdf"`
	Manifest []struct {
		EncryptedManifest string `json:"encrypted_manifest"`
	} `json:"manifest"`
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	b, err := os.ReadFile("../../testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectorFile
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestCreateMetaGetDelete(t *testing.T) {
	e := newEnv(t)
	vec := loadVectors(t)
	manifest, token := vec.Manifest[0].EncryptedManifest, vec.KDF[0].AuthToken

	r := e.do("POST", "/v1/shares", map[string]any{
		"encrypted_manifest": manifest, "auth_token": token, "ttl_seconds": 604800, "has_pwd": true,
	})
	expect(t, r, http.StatusCreated, "")
	if ct := r.header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q", ct)
	}
	m := r.json(t)
	id, _ := m["share_id"].(string)
	secret, _ := m["owner_secret"].(string)
	if !validShareID(id) {
		t.Fatalf("share_id %q is not 12 alphanumerics", id)
	}
	if raw, err := base64.RawURLEncoding.DecodeString(secret); err != nil || len(raw) != 32 {
		t.Fatalf("owner_secret %q is not 32 bytes of unpadded base64url", secret)
	}
	if got, want := int64(m["expire_at"].(float64)), t0.Unix()+604800; got != want {
		t.Fatalf("expire_at = %d, want %d", got, want)
	}
	sh := share{ID: id, OwnerSecret: secret, AuthToken: token, Manifest: manifest}

	// Only the hash of owner_secret is stored.
	row, err := e.store.Get(t.Context(), id, t0.Unix(), false)
	if err != nil {
		t.Fatal(err)
	}
	if row.OwnerSecretHash != hashSecret(secret) || strings.Contains(row.OwnerSecretHash, secret) {
		t.Fatal("owner secret hash mismatch")
	}

	r = e.do("GET", "/v1/shares/"+id+"/meta", nil)
	expect(t, r, http.StatusOK, "")
	meta := r.json(t)
	if meta["share_id"] != id || meta["has_pwd"] != true || meta["online"] != false ||
		meta["online_providers"] != float64(0) || meta["created_at"] != float64(t0.Unix()) ||
		meta["expire_at"] != float64(t0.Unix()+604800) {
		t.Fatalf("meta = %v", meta)
	}

	r = e.do("GET", "/v1/shares/"+id, nil, "X-Auth-Token", token)
	expect(t, r, http.StatusOK, "")
	got := r.json(t)
	if got["encrypted_manifest"] != manifest || got["share_id"] != id || got["has_pwd"] != true ||
		got["online"] != false || got["online_providers"] != float64(0) {
		t.Fatalf("get = %v", got)
	}

	expect(t, e.do("DELETE", "/v1/shares/"+id, nil, "X-Owner-Secret", "wrong"), http.StatusNotFound, "share_not_found")
	expect(t, e.do("DELETE", "/v1/shares/"+id, nil), http.StatusNotFound, "share_not_found")
	r = e.do("DELETE", "/v1/shares/"+id, nil, "X-Owner-Secret", sh.OwnerSecret)
	if r.status != http.StatusNoContent || len(r.body) != 0 {
		t.Fatalf("delete = %d %q", r.status, r.body)
	}
	expect(t, e.do("GET", "/v1/shares/"+id+"/meta", nil), http.StatusNotFound, "share_not_found")
	expect(t, e.do("GET", "/v1/shares/"+id, nil, "X-Auth-Token", token), http.StatusNotFound, "share_not_found")
	expect(t, e.do("DELETE", "/v1/shares/"+id, nil, "X-Owner-Secret", sh.OwnerSecret), http.StatusNotFound, "share_not_found")
}

func TestLongTermShareHasNullExpiry(t *testing.T) {
	e := newEnv(t)
	sh := e.create(0, false)
	if sh.ExpireAt != nil {
		t.Fatalf("expire_at = %v, want null", *sh.ExpireAt)
	}
	r := e.do("GET", "/v1/shares/"+sh.ID+"/meta", nil)
	expect(t, r, http.StatusOK, "")
	if v, ok := r.json(t)["expire_at"]; !ok || v != nil {
		t.Fatalf("meta expire_at = %v (present=%v), want null", v, ok)
	}
	if !strings.Contains(string(r.body), `"expire_at":null`) {
		t.Fatalf("expire_at must be serialized as null: %s", r.body)
	}
}

func TestExpiredShareBehavesAsMissing(t *testing.T) {
	e := newEnv(t)
	sh := e.create(3600, false)
	e.clk.Advance(3599 * time.Second)
	expect(t, e.do("GET", "/v1/shares/"+sh.ID+"/meta", nil), http.StatusOK, "")
	e.clk.Advance(time.Second) // expire_at <= now
	expect(t, e.do("GET", "/v1/shares/"+sh.ID+"/meta", nil), http.StatusNotFound, "share_not_found")
	expect(t, e.do("GET", "/v1/shares/"+sh.ID, nil, "X-Auth-Token", sh.AuthToken), http.StatusNotFound, "share_not_found")
	expect(t, e.challenge(sh, e.challengeBody("1", 0, 4095)), http.StatusNotFound, "share_not_found")
	expect(t, e.do("DELETE", "/v1/shares/"+sh.ID, nil, "X-Owner-Secret", sh.OwnerSecret), http.StatusNotFound, "share_not_found")
}

func TestUnknownShareAndBadIDs(t *testing.T) {
	e := newEnv(t)
	for _, id := range []string{"aB3k9Xm2Qp7Z", "short", "aB3k9Xm2Qp7_", "aB3k9Xm2Qp7Z1"} {
		expect(t, e.do("GET", "/v1/shares/"+id+"/meta", nil), http.StatusNotFound, "share_not_found")
		expect(t, e.do("GET", "/v1/shares/"+id, nil, "X-Auth-Token", randHex(64)), http.StatusNotFound, "share_not_found")
	}
	expect(t, e.do("GET", "/v1/nope", nil), http.StatusNotFound, "not_found")
	expect(t, e.do("PUT", "/v1/shares", "{}"), http.StatusMethodNotAllowed, "method_not_allowed")
	expect(t, e.do("POST", "/v1/shares/aB3k9Xm2Qp7Z/meta", "{}"), http.StatusMethodNotAllowed, "method_not_allowed")
}

func TestCreateValidation(t *testing.T) {
	e := newEnv(t)
	good := func() map[string]any {
		return map[string]any{"encrypted_manifest": fakeManifest(100), "auth_token": randHex(64), "ttl_seconds": 3600, "has_pwd": false}
	}
	with := func(k string, v any) map[string]any {
		m := good()
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	short := make([]byte, 29)
	short[0] = 1
	badVersion, _ := base64.StdEncoding.DecodeString(fakeManifest(100))
	badVersion[0] = 2

	cases := map[string]any{
		"not json":              "{",
		"array":                 "[]",
		"trailing data":         `{"encrypted_manifest":"x"} {}`,
		"missing manifest":      with("encrypted_manifest", nil),
		"missing token":         with("auth_token", nil),
		"missing ttl":           with("ttl_seconds", nil),
		"manifest not string":   with("encrypted_manifest", 12),
		"manifest not base64":   with("encrypted_manifest", "!!!!"),
		"manifest unpadded":     with("encrypted_manifest", strings.TrimRight(fakeManifest(100), "=")),
		"manifest with newline": with("encrypted_manifest", fakeManifest(99)[:8]+"\n"+fakeManifest(99)[8:]),
		"manifest empty":        with("encrypted_manifest", ""),
		"manifest 29 bytes":     with("encrypted_manifest", base64.StdEncoding.EncodeToString(short)),
		"manifest bad version":  with("encrypted_manifest", base64.StdEncoding.EncodeToString(badVersion)),
		"token uppercase":       with("auth_token", strings.ToUpper(randHex(64))+"A"),
		"token short":           with("auth_token", randHex(62)),
		"token not hex":         with("auth_token", strings.Repeat("g", 64)),
		"ttl too small":         with("ttl_seconds", 3599),
		"ttl too large":         with("ttl_seconds", 2592001),
		"ttl negative":          with("ttl_seconds", -1),
		"ttl float":             with("ttl_seconds", 3600.5),
		"ttl string":            with("ttl_seconds", "3600"),
		"has_pwd not bool":      with("has_pwd", "yes"),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			expect(t, e.do("POST", "/v1/shares", body), http.StatusBadRequest, "invalid_request")
		})
	}
	for _, ttl := range []int{0, 3600, 2592000} {
		expect(t, e.do("POST", "/v1/shares", with("ttl_seconds", ttl)), http.StatusCreated, "")
	}
	// 30 bytes is the smallest acceptable payload.
	thirty := make([]byte, 30)
	thirty[0] = 1
	expect(t, e.do("POST", "/v1/shares", with("encrypted_manifest", base64.StdEncoding.EncodeToString(thirty))), http.StatusCreated, "")
	// has_pwd is optional.
	expect(t, e.do("POST", "/v1/shares", with("has_pwd", nil)), http.StatusCreated, "")
}

func TestCreateSizeLimits(t *testing.T) {
	e := newEnv(t)
	// Exactly 2 MiB decoded is allowed.
	exact := fakeManifest(2 << 20)
	expect(t, e.do("POST", "/v1/shares", map[string]any{"encrypted_manifest": exact, "auth_token": randHex(64), "ttl_seconds": 0}),
		http.StatusCreated, "")
	// 2 MiB + 1 decoded (body still < 3 MiB) → 413.
	over := fakeManifest(2<<20 + 1)
	expect(t, e.do("POST", "/v1/shares", map[string]any{"encrypted_manifest": over, "auth_token": randHex(64), "ttl_seconds": 0}),
		http.StatusRequestEntityTooLarge, "too_large")
	// Body > 3 MiB → 413 before parsing.
	huge := `{"encrypted_manifest":"` + strings.Repeat("A", 3<<20) + `"}`
	expect(t, e.do("POST", "/v1/shares", huge), http.StatusRequestEntityTooLarge, "too_large")
}

func TestSmallBodyLimit(t *testing.T) {
	e := newEnv(t)
	sh := e.create(0, false)
	body := e.challengeBody("1", 0, 4095)
	body["pad"] = strings.Repeat("x", 16<<10)
	expect(t, e.challenge(sh, body), http.StatusRequestEntityTooLarge, "too_large")

	// Without Content-Length (chunked) the limit is enforced while reading.
	req, _ := http.NewRequest("POST", e.ts.URL+"/v1/shares/"+sh.ID+"/challenge",
		&chunkedReader{r: strings.NewReader(`{"item_id":"` + strings.Repeat("x", 20<<10) + `"}`)})
	req.Header.Set("X-Auth-Token", sh.AuthToken)
	res, err := e.ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("chunked oversize body: status %d", res.StatusCode)
	}
}

// chunkedReader hides the length so net/http uses chunked encoding.
type chunkedReader struct{ r *strings.Reader }

func (c *chunkedReader) Read(p []byte) (int, error) { return c.r.Read(p) }

func TestCORS(t *testing.T) {
	e := newEnv(t)
	req, _ := http.NewRequest("OPTIONS", e.ts.URL+"/v1/shares/aB3k9Xm2Qp7Z/challenge", nil)
	req.Header.Set("Origin", "https://115.com")
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "content-type, x-auth-token")
	res, err := e.ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("preflight status %d", res.StatusCode)
	}
	checkCORS(t, res.Header)

	// Actual responses (success and error) carry the CORS headers too.
	sh := e.create(0, false)
	r := e.do("GET", "/v1/shares/"+sh.ID+"/meta", nil, "Origin", "https://115.com")
	checkCORS(t, r.header)
	r = e.do("GET", "/v1/shares/"+sh.ID, nil, "X-Auth-Token", "bad")
	checkCORS(t, r.header)
	checkCORS(t, e.do("GET", "/healthz", nil).header)
}

func checkCORS(t *testing.T, h http.Header) {
	t.Helper()
	want := map[string]string{
		"Access-Control-Allow-Origin":  "*",
		"Access-Control-Allow-Headers": "Content-Type, X-Auth-Token, X-Owner-Secret",
		"Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
	}
	for k, v := range want {
		if got := h.Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
}

func TestAuthTokenLockout(t *testing.T) {
	e := newEnv(t)
	sh := e.create(0, true)
	other := e.create(0, true)
	ip1 := []string{"X-Real-IP", "198.51.100.1"}
	ip2 := []string{"X-Real-IP", "198.51.100.2"}
	get := func(token string, ip []string) resp {
		return e.do("GET", "/v1/shares/"+sh.ID, nil, append([]string{"X-Auth-Token", token}, ip...)...)
	}

	expect(t, get(sh.AuthToken, ip1), http.StatusOK, "")
	// Missing header counts as a failure too.
	expect(t, e.do("GET", "/v1/shares/"+sh.ID, nil, ip1...), http.StatusForbidden, "invalid_auth_token")
	e.clk.Advance(10 * time.Minute)
	for i := 0; i < 8; i++ {
		expect(t, get(randHex(64), ip1), http.StatusForbidden, "invalid_auth_token")
	}
	// The challenge endpoint shares the same failure counter: 10th failure.
	expect(t, e.challenge(share{ID: sh.ID, AuthToken: randHex(64)}, e.challengeBody("1", 0, 4095), ip1...),
		http.StatusForbidden, "invalid_auth_token")

	// Locked: even the correct token is refused, on both endpoints.
	r := get(sh.AuthToken, ip1)
	expect(t, r, http.StatusTooManyRequests, "too_many_attempts")
	if ra, _ := strconv.Atoi(r.header.Get("Retry-After")); ra <= 0 || ra > 3600 {
		t.Fatalf("Retry-After = %q", r.header.Get("Retry-After"))
	}
	expect(t, e.challenge(sh, e.challengeBody("1", 0, 4095), ip1...), http.StatusTooManyRequests, "too_many_attempts")
	expect(t, get(randHex(64), ip1), http.StatusTooManyRequests, "too_many_attempts")

	// Other IPs and other shares are unaffected; meta needs no auth.
	expect(t, get(sh.AuthToken, ip2), http.StatusOK, "")
	expect(t, e.do("GET", "/v1/shares/"+other.ID, nil, append([]string{"X-Auth-Token", other.AuthToken}, ip1...)...), http.StatusOK, "")
	expect(t, e.do("GET", "/v1/shares/"+sh.ID+"/meta", nil, ip1...), http.StatusOK, "")

	// The window slides: the first failure (at t0) leaves after one hour.
	e.clk.Set(t0.Add(time.Hour - time.Second))
	expect(t, get(sh.AuthToken, ip1), http.StatusTooManyRequests, "too_many_attempts")
	e.clk.Set(t0.Add(time.Hour))
	expect(t, get(sh.AuthToken, ip1), http.StatusOK, "")
	// One slot freed: the next failure locks again.
	expect(t, get(randHex(64), ip1), http.StatusForbidden, "invalid_auth_token")
	expect(t, get(sh.AuthToken, ip1), http.StatusTooManyRequests, "too_many_attempts")
}

func TestCreateRateLimit(t *testing.T) {
	e := newEnv(t, func(o *envOpts) { o.cfg.RateCreatePerHr = 3 })
	ip1 := []string{"X-Real-IP", "203.0.113.7"}
	body := func() map[string]any {
		return map[string]any{"encrypted_manifest": fakeManifest(64), "auth_token": randHex(64), "ttl_seconds": 0}
	}
	expect(t, e.do("POST", "/v1/shares", body(), ip1...), http.StatusCreated, "")
	expect(t, e.do("POST", "/v1/shares", "{bad", ip1...), http.StatusBadRequest, "invalid_request") // attempts count
	expect(t, e.do("POST", "/v1/shares", body(), ip1...), http.StatusCreated, "")
	r := e.do("POST", "/v1/shares", body(), ip1...)
	expect(t, r, http.StatusTooManyRequests, "rate_limited")
	if r.header.Get("Retry-After") == "" {
		t.Fatal("missing Retry-After")
	}
	expect(t, e.do("POST", "/v1/shares", body(), "X-Real-IP", "203.0.113.8"), http.StatusCreated, "")
	// Other endpoints are not affected by the create limit.
	expect(t, e.do("GET", "/v1/shares/aB3k9Xm2Qp7Z/meta", nil, ip1...), http.StatusNotFound, "share_not_found")
	e.clk.Advance(time.Hour)
	expect(t, e.do("POST", "/v1/shares", body(), ip1...), http.StatusCreated, "")
}

func TestAPIRateLimit(t *testing.T) {
	e := newEnv(t, func(o *envOpts) { o.cfg.RateAPIPerSec = 15; o.cfg.RateAPIBurst = 30 })
	ip := []string{"X-Real-IP", "192.0.2.10"}
	meta := func() resp { return e.do("GET", "/v1/shares/aB3k9Xm2Qp7Z/meta", nil, ip...) }
	for i := 0; i < 30; i++ {
		expect(t, meta(), http.StatusNotFound, "share_not_found")
	}
	r := meta()
	expect(t, r, http.StatusTooManyRequests, "rate_limited")
	if r.header.Get("Retry-After") != "1" {
		t.Fatalf("Retry-After = %q", r.header.Get("Retry-After"))
	}
	// Preflights, /healthz, the preview page and other IPs are not limited.
	pre, _ := http.NewRequest("OPTIONS", e.ts.URL+"/v1/shares/aB3k9Xm2Qp7Z/meta", nil)
	pre.Header.Set("X-Real-IP", "192.0.2.10")
	res, err := e.ts.Client().Do(pre)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("preflight while limited: %d", res.StatusCode)
	}
	expect(t, e.do("GET", "/healthz", nil, ip...), http.StatusOK, "")
	expect(t, e.do("GET", "/s/aB3k9Xm2Qp7Z", nil, ip...), http.StatusOK, "")
	expect(t, e.do("GET", "/v1/shares/aB3k9Xm2Qp7Z/meta", nil, "X-Real-IP", "192.0.2.11"), http.StatusNotFound, "")
	// The WebSocket handshake counts as a /v1 request.
	if _, err := e.tryDial(ip...); err == nil {
		t.Fatal("websocket handshake should be rate limited")
	} else if de, ok := err.(*dialError); !ok || de.status != http.StatusTooManyRequests {
		t.Fatalf("dial error = %v", err)
	}

	e.clk.Advance(time.Second) // +15 tokens
	for i := 0; i < 15; i++ {
		expect(t, meta(), http.StatusNotFound, "share_not_found")
	}
	expect(t, meta(), http.StatusTooManyRequests, "rate_limited")
}

func TestClientIPKeying(t *testing.T) {
	e := newEnv(t, func(o *envOpts) { o.cfg.TrustProxyHeader = "" })
	r, _ := http.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.0.2.1:5555"
	r.Header.Set("X-Real-IP", "10.0.0.1")
	if got := e.srv.clientIP(r); got != "192.0.2.1" {
		t.Fatalf("without TRUST_PROXY_HEADER: %q", got)
	}
	e.srv.cfg.TrustProxyHeader = "X-Forwarded-For"
	r.Header.Set("X-Forwarded-For", "1.1.1.1, 203.0.113.9")
	if got := e.srv.clientIP(r); got != "203.0.113.9" {
		t.Fatalf("X-Forwarded-For: %q", got)
	}
	r.Header.Set("X-Forwarded-For", "garbage")
	if got := e.srv.clientIP(r); got != "192.0.2.1" {
		t.Fatalf("invalid header falls back to peer: %q", got)
	}
	r.Header.Set("X-Forwarded-For", "2001:db8:1:2:3:4:5:6")
	if got := e.srv.clientIP(r); got != "2001:db8:1:2::/64" {
		t.Fatalf("IPv6 grouped by /64: %q", got)
	}
	r.Header.Set("X-Forwarded-For", "::ffff:198.51.100.3")
	if got := e.srv.clientIP(r); got != "198.51.100.3" {
		t.Fatalf("IPv4-mapped: %q", got)
	}
}

// A proxy that adds its own X-Forwarded-For line (HAProxy) must not let the
// client-supplied first line choose the rate-limit key.
func TestClientIPForwardedForSpoofing(t *testing.T) {
	e := newEnv(t, func(o *envOpts) { o.cfg.TrustProxyHeader = "X-Forwarded-For" })
	const peer = "192.0.2.1"
	cases := []struct {
		name  string
		lines []string
		want  string
	}{
		{"single", []string{"203.0.113.9"}, "203.0.113.9"},
		{"comma list", []string{"1.1.1.1, 2.2.2.2,203.0.113.9"}, "203.0.113.9"},
		{"proxy appends separate line", []string{"1.1.1.1", "203.0.113.9"}, "203.0.113.9"},
		{"spoofed list then proxy line", []string{"1.1.1.1, 6.6.6.6", "203.0.113.9"}, "203.0.113.9"},
		{"proxy line is a list", []string{"1.1.1.1", "10.0.0.7, 203.0.113.9"}, "203.0.113.9"},
		{"client trailing comma", []string{"1.1.1.1,", "203.0.113.9"}, "203.0.113.9"},
		{"with port", []string{"1.1.1.1", "203.0.113.9:4711"}, "203.0.113.9"},
		{"IPv6 with port", []string{"[2001:db8:1:2::9]:4711"}, "2001:db8:1:2::/64"},
		// The right-most entry is unusable: fall back to the TCP peer, never
		// to a client-controlled entry further left.
		{"garbage last line", []string{"203.0.113.9", "garbage"}, peer},
		{"garbage last entry", []string{"203.0.113.9, garbage"}, peer},
		{"empty last line", []string{"203.0.113.9", ""}, peer},
		{"trailing comma", []string{"203.0.113.9,"}, peer},
		{"only commas", []string{" , "}, peer},
		{"empty header", []string{""}, peer},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := http.NewRequest("GET", "/", nil)
			r.RemoteAddr = peer + ":5555"
			for _, l := range tc.lines {
				r.Header.Add("X-Forwarded-For", l)
			}
			if got := e.srv.clientIP(r); got != tc.want {
				t.Fatalf("clientIP(%q) = %q, want %q", tc.lines, got, tc.want)
			}
		})
	}
}

// End to end: rotating the first X-Forwarded-For line does not reset the
// per-IP limit when the proxy appends its own line.
func TestForwardedForRotationDoesNotEvadeRateLimit(t *testing.T) {
	e := newEnv(t, func(o *envOpts) {
		o.cfg.TrustProxyHeader = "X-Forwarded-For"
		o.cfg.RateAPIPerSec = 1
		o.cfg.RateAPIBurst = 3
	})
	get := func(i int) resp {
		req, _ := http.NewRequest("GET", e.ts.URL+"/v1/shares/aB3k9Xm2Qp7Z/meta", nil)
		req.Header.Add("X-Forwarded-For", fmt.Sprintf("10.9.%d.%d", i/256, i%256)) // attacker-chosen
		req.Header.Add("X-Forwarded-For", "203.0.113.50")                          // appended by the proxy
		res, err := e.ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return resp{status: res.StatusCode, header: res.Header, body: b}
	}
	for i := 0; i < 3; i++ {
		expect(t, get(i), http.StatusNotFound, "share_not_found")
	}
	expect(t, get(3), http.StatusTooManyRequests, "rate_limited")
}

func TestHealthz(t *testing.T) {
	e := newEnv(t)
	r := e.do("GET", "/healthz", nil)
	expect(t, r, http.StatusOK, "")
	if m := r.json(t); m["status"] != "ok" || m["online_connections"] != float64(0) {
		t.Fatalf("healthz = %v", m)
	}
	c := e.dial()
	c.send(`{"type":"ping"}`)
	c.recv("pong")
	if m := e.do("GET", "/healthz", nil).json(t); m["online_connections"] != float64(1) {
		t.Fatalf("healthz = %v", m)
	}
}
