package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/Bespertrijun/drivecat-115-relay/internal/hub"
)

func ackLists(t *testing.T, ack map[string]any) (accepted []string, rejected map[string]string) {
	t.Helper()
	acc, ok1 := ack["accepted"].([]any)
	rej, ok2 := ack["rejected"].([]any)
	if !ok1 || !ok2 {
		t.Fatalf("register_ack must carry accepted and rejected arrays: %v", ack)
	}
	for _, a := range acc {
		accepted = append(accepted, a.(string))
	}
	rejected = map[string]string{}
	for _, r := range rej {
		m := r.(map[string]any)
		rejected[m["share_id"].(string)] = m["reason"].(string)
	}
	return accepted, rejected
}

func TestRegisterAck(t *testing.T) {
	e := newEnv(t)
	expired := e.create(3600, false) // expires at t0+3600
	good := e.create(0, false)
	deleted := e.create(0, false)
	expect(t, e.do("DELETE", "/v1/shares/"+deleted.ID, nil, "X-Owner-Secret", deleted.OwnerSecret), http.StatusNoContent, "")
	e.clk.Advance(1800 * time.Second)
	good2 := e.create(3600, false) // expires at t0+5400
	e.clk.Set(t0.Add(3600 * time.Second))

	c := e.dial()
	wrongSecret := e.create(0, false)
	noSecret := e.create(0, false)
	ack := c.register(
		good,
		good2,
		share{ID: good.ID, OwnerSecret: good.OwnerSecret}, // duplicate entry
		expired,
		share{ID: wrongSecret.ID, OwnerSecret: "wrong-secret"},
		share{ID: noSecret.ID, OwnerSecret: ""},
		deleted,
		share{ID: "aB3k9Xm2Qp7Z", OwnerSecret: "x"},
		share{ID: "bad id", OwnerSecret: "x"},
		share{ID: good2.ID + "x", OwnerSecret: good2.OwnerSecret},
	)
	if ack["type"] != "register_ack" {
		t.Fatalf("ack = %v", ack)
	}
	accepted, rejected := ackLists(t, ack)
	if fmt.Sprint(accepted) != fmt.Sprint([]string{good.ID, good2.ID}) {
		t.Fatalf("accepted = %v", accepted)
	}
	for _, id := range []string{expired.ID, wrongSecret.ID, noSecret.ID, deleted.ID, "aB3k9Xm2Qp7Z"} {
		if rejected[id] != "not_found_or_expired" {
			t.Fatalf("rejected[%q] = %q (all: %v)", id, rejected[id], rejected)
		}
	}
	// Malformed share ids are skipped, never echoed back.
	if len(rejected) != 5 {
		t.Fatalf("rejected = %v", rejected)
	}

	m := e.do("GET", "/v1/shares/"+good.ID+"/meta", nil).json(t)
	if m["online"] != true || m["online_providers"] != float64(1) {
		t.Fatalf("meta after register = %v", m)
	}
	m = e.do("GET", "/v1/shares/"+good.ID, nil, "X-Auth-Token", good.AuthToken).json(t)
	if m["online"] != true || m["online_providers"] != float64(1) {
		t.Fatalf("get after register = %v", m)
	}

	// Expired shares are rejected at register time.
	e.clk.Set(t0.Add(5400 * time.Second))
	_, rejected = ackLists(t, c.register(good2))
	if rejected[good2.ID] != "not_found_or_expired" {
		t.Fatalf("expired share accepted: %v", rejected)
	}

	// Registering refreshes last_active_at.
	e.clk.Set(t0.Add(6000 * time.Second))
	c.register(good)
	row, err := e.store.Get(context.Background(), good.ID, e.clk.Now().Unix(), false)
	if err != nil || row.LastActiveAt != t0.Unix()+6000 {
		t.Fatalf("last_active_at = %v (%v)", row, err)
	}

	// Closing the connection takes the provider offline.
	c.close()
	waitFor(t, "provider offline", func() bool { return e.hub.Online(good.ID) == 0 })
}

func TestRegisterEmptyAndMultipleConnections(t *testing.T) {
	e := newEnv(t)
	sh := e.create(0, false)
	c1 := e.dial()
	acc, rej := ackLists(t, c1.register())
	if len(acc) != 0 || len(rej) != 0 {
		t.Fatalf("empty register: %v %v", acc, rej)
	}
	c1.register(sh)
	c2 := e.dial()
	c2.register(sh)
	if n := e.hub.Online(sh.ID); n != 2 {
		t.Fatalf("online providers = %d, want 2", n)
	}
	c1.close()
	waitFor(t, "one provider left", func() bool { return e.hub.Online(sh.ID) == 1 })
}

func TestMaxSharesPerConnection(t *testing.T) {
	e := newEnv(t, func(o *envOpts) { o.hub.MaxSharesPerConn = 3 })
	var shares []share
	for i := 0; i < 5; i++ {
		shares = append(shares, e.create(0, false))
	}
	c := e.dial()
	acc, rej := ackLists(t, c.register(shares[:4]...))
	if len(acc) != 3 || rej[shares[3].ID] != "too_many_shares" {
		t.Fatalf("accepted=%v rejected=%v", acc, rej)
	}
	// Re-registering an already claimed share is still accepted at the limit.
	acc, rej = ackLists(t, c.register(shares[0], shares[4]))
	if len(acc) != 1 || acc[0] != shares[0].ID || rej[shares[4].ID] != "too_many_shares" {
		t.Fatalf("accepted=%v rejected=%v", acc, rej)
	}
	// Unregistering frees a slot.
	c.send(map[string]any{"type": "unregister", "share_ids": []string{shares[1].ID}})
	acc, _ = ackLists(t, c.register(shares[4]))
	if len(acc) != 1 {
		t.Fatalf("after unregister accepted=%v", acc)
	}
}

func TestDefaultMaxSharesPerConnectionIs1000(t *testing.T) {
	e := newEnv(t)
	if e.hub == nil {
		t.Fatal("no hub")
	}
	// Claim directly through the hub (1001 HTTP creates would be slow).
	c, err := e.hub.Attach("x")
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 1001)
	for i := range ids {
		ids[i] = fmt.Sprintf("share%07d", i)
	}
	acc, over := e.hub.Claim(c, ids)
	if len(acc) != 1000 || len(over) != 1 {
		t.Fatalf("accepted %d, over %d", len(acc), len(over))
	}
}

func TestUnregister(t *testing.T) {
	e := newEnv(t)
	a, b := e.create(0, false), e.create(0, false)
	c := e.dial()
	c.register(a, b)
	c.send(map[string]any{"type": "unregister", "share_ids": []any{a.ID, 42, "nonexistent00"}})
	// No ack for unregister; a ping round trip orders the frames.
	c.send(`{"type":"ping"}`)
	c.recv("pong")
	if e.hub.Online(a.ID) != 0 || e.hub.Online(b.ID) != 1 {
		t.Fatalf("online a=%d b=%d", e.hub.Online(a.ID), e.hub.Online(b.ID))
	}
	m := e.do("GET", "/v1/shares/"+a.ID+"/meta", nil).json(t)
	if m["online"] != false {
		t.Fatalf("meta = %v", m)
	}
	expect(t, e.challenge(a, e.challengeBody("1", 0, 4095)), http.StatusServiceUnavailable, "share_offline")
	if e.hub.ConnCount() != 1 {
		t.Fatal("unregister must not close the connection")
	}
}

func TestAppLevelPing(t *testing.T) {
	e := newEnv(t)
	c := e.dial()
	c.send(map[string]any{"type": "ping"})
	if m := c.recv("pong"); len(m) != 1 {
		t.Fatalf("pong = %v", m)
	}
}

func TestChallengeRoundTrip(t *testing.T) {
	e := newEnv(t)
	sh := e.create(0, false)
	p := e.dial()
	p.register(sh)
	sha := strings.Repeat("ab", 20)
	got := p.serve(okReply(sha))

	e.clk.Advance(time.Minute)
	body := map[string]any{"item_id": "42", "start": 1048576, "end": 1179647, "ts": 1733500123, "mac": strings.Repeat("0f", 32)}
	r := e.challenge(sh, body)
	expect(t, r, http.StatusOK, "")
	if m := r.json(t); len(m) != 1 || m["sha1"] != sha {
		t.Fatalf("challenge response = %s", r.body)
	}
	ch := <-got
	reqID, _ := ch["req_id"].(string)
	if len(reqID) < 16 {
		t.Fatalf("req_id = %q", reqID)
	}
	want := map[string]any{
		"type": "challenge", "share_id": sh.ID, "item_id": "42", "start": float64(1048576),
		"end": float64(1179647), "ts": float64(1733500123), "mac": strings.Repeat("0f", 32),
	}
	for k, v := range want {
		if ch[k] != v {
			t.Fatalf("challenge[%s] = %v, want %v (frame %v)", k, ch[k], v, ch)
		}
	}
	if len(ch) != len(want)+1 {
		t.Fatalf("unexpected fields in challenge frame: %v", ch)
	}
	// challenge refreshes last_active_at
	row, _ := e.store.Get(context.Background(), sh.ID, e.clk.Now().Unix(), false)
	if row.LastActiveAt != e.clk.Now().Unix() {
		t.Fatalf("last_active_at not refreshed: %d", row.LastActiveAt)
	}
	if e.hub.PendingCount() != 0 {
		t.Fatal("pending not cleaned up")
	}
}

func TestChallengeResultMapping(t *testing.T) {
	e := newEnv(t)
	sh := e.create(0, false)
	p := e.dial()
	p.register(sh)

	var mu sync.Mutex
	var next func(reqID any) any
	p.serve(func(ch map[string]any) any {
		mu.Lock()
		defer mu.Unlock()
		return next(ch["req_id"])
	})
	fail := func(code, msg string) func(any) any {
		return func(id any) any {
			return map[string]any{"type": "challenge_result", "req_id": id, "ok": false, "code": code, "message": msg}
		}
	}
	raw := func(fields string) func(any) any {
		return func(id any) any {
			return map[string]any{"__raw": fmt.Sprintf(`{"type":"challenge_result","req_id":%q%s}`, id, fields)}
		}
	}
	cases := []struct {
		name   string
		reply  func(any) any
		status int
		code   string
	}{
		{"busy", fail("busy", "provider busy"), 429, "provider_busy"},
		{"limit_exceeded", fail("limit_exceeded", ""), 403, "share_limit_exceeded"},
		{"rejected", fail("rejected", "bad mac"), 403, "challenge_rejected"},
		{"not_found", fail("not_found", ""), 404, "item_not_found"},
		{"bad_request", fail("bad_request", ""), 400, "invalid_range"},
		{"error", fail("error", "disk on fire"), 502, "provider_error"},
		{"unknown code", fail("weird", ""), 502, "provider_error"},
		{"ok without sha1", raw(`,"ok":true`), 502, "provider_error"},
		{"ok with uppercase sha1", raw(`,"ok":true,"sha1":"` + strings.Repeat("AB", 20) + `"`), 502, "provider_error"},
		{"ok with short sha1", raw(`,"ok":true,"sha1":"abc"`), 502, "provider_error"},
		{"ok missing", raw(`,"sha1":"` + strings.Repeat("ab", 20) + `"`), 502, "provider_error"},
		{"ok null", raw(`,"ok":null,"code":"busy"`), 502, "provider_error"},
		{"ok as string", raw(`,"ok":"true","sha1":"` + strings.Repeat("ab", 20) + `"`), 502, "provider_error"},
		{"code missing", raw(`,"ok":false`), 502, "provider_error"},
		{"code not string", raw(`,"ok":false,"code":1`), 502, "provider_error"},
		{"success", raw(`,"ok":true,"sha1":"` + strings.Repeat("cd", 20) + `"`), 200, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			next = func(id any) any {
				r := tc.reply(id)
				if m, ok := r.(map[string]any); ok {
					if s, ok := m["__raw"].(string); ok {
						return []byte(s)
					}
				}
				return r
			}
			mu.Unlock()
			r := e.challenge(sh, e.challengeBody("1", 0, 4095))
			expect(t, r, tc.status, tc.code)
			if tc.name == "error" && r.json(t)["message"] != "disk on fire" {
				t.Fatalf("provider message not passed through: %s", r.body)
			}
			if tc.status == 200 && r.json(t)["sha1"] != strings.Repeat("cd", 20) {
				t.Fatalf("body = %s", r.body)
			}
		})
	}
}

func TestChallengeMessageTruncated(t *testing.T) {
	status, body := challengeResultHTTP(hub.Result{Code: "error", Message: strings.Repeat("字", 500)})
	if status != http.StatusBadGateway {
		t.Fatal(status)
	}
	if got := []rune(body.(errorBody).Message); len(got) != 200 {
		t.Fatalf("message length %d", len(got))
	}
}

func TestChallengeTimeout(t *testing.T) {
	e := newEnv(t, func(o *envOpts) { o.cfg.ChallengeTimeout = 300 * time.Millisecond })
	sh := e.create(0, false)
	p := e.dial()
	p.register(sh)
	got := p.serve(func(map[string]any) any { return nil }) // never answers

	start := time.Now()
	expect(t, e.challenge(sh, e.challengeBody("1", 0, 4095)), http.StatusGatewayTimeout, "challenge_timeout")
	if d := time.Since(start); d < 300*time.Millisecond || d > 3*time.Second {
		t.Fatalf("timeout took %v", d)
	}
	ch := <-got
	if e.hub.PendingCount() != 0 {
		t.Fatal("pending not cleaned up after timeout")
	}
	// A late answer is ignored and does not disturb the connection.
	p.send(map[string]any{"type": "challenge_result", "req_id": ch["req_id"], "ok": true, "sha1": strings.Repeat("ab", 20)})
	p.send(`{"type":"ping"}`)
	waitFor(t, "connection still usable", func() bool { return e.hub.Online(sh.ID) == 1 })
}

func TestProviderDisconnectMidRequest(t *testing.T) {
	e := newEnv(t, func(o *envOpts) { o.cfg.ChallengeTimeout = 10 * time.Second })
	sh := e.create(0, false)
	p := e.dial()
	p.register(sh)
	p.serve(func(map[string]any) any {
		go p.c.CloseNow() // drop the connection instead of answering
		return nil
	})
	start := time.Now()
	r := e.challenge(sh, e.challengeBody("1", 0, 4095))
	expect(t, r, http.StatusGatewayTimeout, "challenge_timeout")
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("disconnect should fail fast, took %v", d)
	}
	waitFor(t, "share offline", func() bool { return e.hub.Online(sh.ID) == 0 })
	expect(t, e.challenge(sh, e.challengeBody("1", 0, 4095)), http.StatusServiceUnavailable, "share_offline")
}

func TestNoProviderOnline(t *testing.T) {
	e := newEnv(t)
	sh := e.create(0, false)
	expect(t, e.challenge(sh, e.challengeBody("1", 0, 4095)), http.StatusServiceUnavailable, "share_offline")
}

func TestRoundRobinAcrossProviders(t *testing.T) {
	e := newEnv(t)
	sh := e.create(0, false)
	p1, p2 := e.dial(), e.dial()
	p1.register(sh)
	p2.register(sh)
	sha1, sha2 := strings.Repeat("11", 20), strings.Repeat("22", 20)
	got1 := p1.serve(okReply(sha1))
	got2 := p2.serve(okReply(sha2))

	var seq []string
	for i := 0; i < 6; i++ {
		r := e.challenge(sh, e.challengeBody("1", 0, 4095))
		expect(t, r, http.StatusOK, "")
		seq = append(seq, r.json(t)["sha1"].(string))
	}
	for i := 1; i < len(seq); i++ {
		if seq[i] == seq[i-1] {
			t.Fatalf("not round-robin: %v", seq)
		}
	}
	if len(got1) != 3 || len(got2) != 3 {
		t.Fatalf("distribution p1=%d p2=%d", len(got1), len(got2))
	}
}

func TestResultFromNonTargetConnectionIgnored(t *testing.T) {
	e := newEnv(t)
	sh := e.create(0, false)
	p1, p2 := e.dial(), e.dial()
	p1.register(sh)
	p2.register() // connected, but not a provider of sh
	reqIDs := make(chan any, 1)
	p1.serve(func(ch map[string]any) any {
		reqIDs <- ch["req_id"]
		return nil
	})
	done := make(chan resp, 1)
	go func() { done <- e.challenge(sh, e.challengeBody("1", 0, 4095)) }()
	id := <-reqIDs
	// p2 (not the target) answers first: ignored.
	p2.send(map[string]any{"type": "challenge_result", "req_id": id, "ok": true, "sha1": strings.Repeat("99", 20)})
	p2.send(`{"type":"ping"}`)
	p2.recv("pong")
	select {
	case r := <-done:
		t.Fatalf("request completed by non-target connection: %s", r.body)
	case <-time.After(100 * time.Millisecond):
	}
	p1.send(map[string]any{"type": "challenge_result", "req_id": id, "ok": true, "sha1": strings.Repeat("11", 20)})
	r := <-done
	expect(t, r, http.StatusOK, "")
	if r.json(t)["sha1"] != strings.Repeat("11", 20) {
		t.Fatalf("wrong result: %s", r.body)
	}
}

func TestChallengeValidation(t *testing.T) {
	e := newEnv(t)
	sh := e.create(0, false)
	base := func() map[string]any { return e.challengeBody("1", 0, 4095) }
	with := func(k string, v any) map[string]any {
		m := base()
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	invalidRequest := map[string]any{
		"not json":        "{",
		"missing item_id": with("item_id", nil),
		"missing start":   with("start", nil),
		"missing end":     with("end", nil),
		"missing ts":      with("ts", nil),
		"missing mac":     with("mac", nil),
		"empty item_id":   with("item_id", ""),
		"item_id 33":      with("item_id", strings.Repeat("x", 33)),
		"item_id number":  with("item_id", 1),
		"start string":    with("start", "0"),
		"start float":     with("start", 0.5),
		"end exponent":    `{"item_id":"1","start":0,"end":1e3,"ts":1,"mac":"` + randHex(64) + `"}`,
		"ts float":        with("ts", 1.5),
		"mac uppercase":   with("mac", strings.ToUpper(randHex(64))+"F"),
		"mac short":       with("mac", randHex(62)),
	}
	for name, body := range invalidRequest {
		t.Run(name, func(t *testing.T) {
			expect(t, e.challenge(sh, body), http.StatusBadRequest, "invalid_request")
		})
	}
	invalidRange := map[string]any{
		"negative start": with("start", -1),
		"end < start":    map[string]any{"item_id": "1", "start": 10, "end": 9, "ts": 1, "mac": randHex(64)},
		"too long":       map[string]any{"item_id": "1", "start": 0, "end": 1 << 20, "ts": 1, "mac": randHex(64)},
		"huge end":       map[string]any{"item_id": "1", "start": 0, "end": int64(1<<63 - 1), "ts": 1, "mac": randHex(64)},
	}
	for name, body := range invalidRange {
		t.Run(name, func(t *testing.T) {
			expect(t, e.challenge(sh, body), http.StatusBadRequest, "invalid_range")
		})
	}
	// Boundaries pass validation (and then find no provider).
	for name, body := range map[string]any{
		"1 MiB":          map[string]any{"item_id": "1", "start": 0, "end": 1<<20 - 1, "ts": 1, "mac": randHex(64)},
		"single byte":    map[string]any{"item_id": "1", "start": 5, "end": 5, "ts": 1, "mac": randHex(64)},
		"32 rune id":     with("item_id", strings.Repeat("字", 32)),
		"negative ts":    with("ts", -5),
		"extra field ok": with("extra", true),
	} {
		t.Run(name, func(t *testing.T) {
			expect(t, e.challenge(sh, body), http.StatusServiceUnavailable, "share_offline")
		})
	}
	// Auth is checked before the body.
	expect(t, e.challenge(share{ID: sh.ID, AuthToken: randHex(64)}, "{"), http.StatusForbidden, "invalid_auth_token")
}

func TestDeleteDropsRoutes(t *testing.T) {
	e := newEnv(t)
	a, b := e.create(0, false), e.create(0, false)
	p := e.dial()
	p.register(a, b)
	p.serve(okReply(strings.Repeat("ab", 20)))

	expect(t, e.do("DELETE", "/v1/shares/"+a.ID, nil, "X-Owner-Secret", a.OwnerSecret), http.StatusNoContent, "")
	if e.hub.Online(a.ID) != 0 {
		t.Fatal("deleted share still routed")
	}
	if e.hub.Online(b.ID) != 1 || e.hub.ConnCount() != 1 {
		t.Fatal("delete must not affect other shares or close the connection")
	}
	expect(t, e.challenge(a, e.challengeBody("1", 0, 4095)), http.StatusNotFound, "share_not_found")
	expect(t, e.challenge(b, e.challengeBody("1", 0, 4095)), http.StatusOK, "")
}

func TestInvalidFramesDontKillHub(t *testing.T) {
	e := newEnv(t)
	sh := e.create(0, false)
	p := e.dial()
	bystander := e.dial()
	bystander.register(sh)

	junk := []string{
		"not json at all",
		"",
		"[]",
		"null",
		"42",
		`{"type":5}`,
		`{"no_type":true}`,
		`{"type":"register"}`,
		`{"type":"register","shares":"x"}`,
		`{"type":"register","shares":[1,"x",null,{"share_id":5}]}`,
		`{"type":"unregister","share_ids":{}}`,
		`{"type":"challenge_result"}`,
		`{"type":"challenge_result","req_id":7,"ok":true}`,
		`{"type":"challenge_result","req_id":"unknown","ok":true,"sha1":"` + strings.Repeat("ab", 20) + `"}`,
		`{"type":"challenge","req_id":"x"}`,
		`{"type":"something_new"}`,
		`{"type":"ping"`,
	}
	for _, j := range junk {
		p.send(j)
	}
	if err := p.c.Write(context.Background(), websocket.MessageBinary, []byte{0, 1, 2}); err != nil {
		t.Fatal(err)
	}
	p.send(`{"type":"ping"}`)
	p.recv("pong")

	// Register with junk entries mixed in: valid ones still work.
	p.send(`{"type":"register","shares":[1,{"share_id":"` + sh.ID + `","owner_secret":"` + sh.OwnerSecret + `"}]}`)
	acc, _ := ackLists(t, p.recv("register_ack"))
	if len(acc) != 1 || acc[0] != sh.ID {
		t.Fatalf("accepted = %v", acc)
	}
	bystander.serve(okReply(strings.Repeat("ab", 20)))
	p.serve(okReply(strings.Repeat("ab", 20)))
	expect(t, e.challenge(sh, e.challengeBody("1", 0, 4095)), http.StatusOK, "")
	expect(t, e.challenge(sh, e.challengeBody("1", 0, 4095)), http.StatusOK, "")
	if e.hub.ConnCount() != 2 {
		t.Fatalf("connections = %d", e.hub.ConnCount())
	}
}

func TestOversizedFrameClosesConnection(t *testing.T) {
	e := newEnv(t)
	p := e.dial()
	p.send(`{"type":"ping","pad":"` + strings.Repeat("x", 64<<10) + `"}`)
	select {
	case <-p.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("connection not closed after oversized frame")
	}
	if websocket.CloseStatus(p.err) != websocket.StatusMessageTooBig {
		t.Fatalf("close status = %v", p.err)
	}
	waitFor(t, "detached", func() bool { return e.hub.ConnCount() == 0 })
	// Other connections still work.
	q := e.dial()
	q.send(`{"type":"ping"}`)
	q.recv("pong")
}

func TestWebSocketPerIPLimit(t *testing.T) {
	e := newEnv(t, func(o *envOpts) { o.cfg.MaxWSPerIP = 2 })
	ip := []string{"X-Real-IP", "198.51.100.77"}
	a := e.dial(ip...)
	e.dial(ip...)
	_, err := e.tryDial(ip...)
	de, ok := err.(*dialError)
	if !ok || de.status != http.StatusTooManyRequests {
		t.Fatalf("third connection: %v", err)
	}
	e.dial("X-Real-IP", "198.51.100.78") // other IP is fine
	a.close()
	waitFor(t, "slot released", func() bool { return e.srv.wsConns.Count("198.51.100.77") == 1 })
	e.dial(ip...)
}

func TestIdleConnectionIsClosed(t *testing.T) {
	e := newEnv(t, func(o *envOpts) {
		o.opts.PingInterval = 40 * time.Millisecond
		o.opts.IdleTimeout = 150 * time.Millisecond
	})
	sh := e.create(0, false)

	// A client that keeps reading answers pings automatically and survives.
	alive := e.dial()
	alive.register(sh)

	// A client that never reads cannot answer pings and gets dropped.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	silent, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(e.ts.URL, "http")+"/v1/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer silent.CloseNow()
	waitFor(t, "two connections", func() bool { return e.hub.ConnCount() == 2 })
	waitFor(t, "idle connection dropped", func() bool { return e.hub.ConnCount() == 1 })

	time.Sleep(300 * time.Millisecond)
	if e.hub.Online(sh.ID) != 1 {
		t.Fatal("active connection was dropped")
	}
	alive.send(`{"type":"ping"}`)
	alive.recv("pong")
}

func TestHubCloseFailsPendingAndClosesSockets(t *testing.T) {
	e := newEnv(t, func(o *envOpts) { o.cfg.ChallengeTimeout = 10 * time.Second })
	sh := e.create(0, false)
	p := e.dial()
	p.register(sh)
	got := p.serve(func(map[string]any) any { return nil })
	done := make(chan resp, 1)
	go func() { done <- e.challenge(sh, e.challengeBody("1", 0, 4095)) }()
	<-got
	e.hub.Close()
	select {
	case r := <-done:
		expect(t, r, http.StatusGatewayTimeout, "challenge_timeout")
	case <-time.After(5 * time.Second):
		t.Fatal("pending challenge not failed on shutdown")
	}
	select {
	case <-p.closed:
		if websocket.CloseStatus(p.err) != websocket.StatusGoingAway {
			t.Fatalf("close status = %v", p.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("socket not closed on shutdown")
	}
	// New connections are refused after shutdown.
	c, err := e.tryDial()
	if err == nil {
		select {
		case <-c.closed:
		case <-time.After(5 * time.Second):
			t.Fatal("connection accepted after hub close")
		}
	}
}

// waitClosed waits for the server to close the client's connection and
// checks the close status.
func waitClosed(t *testing.T, c *wsClient, code websocket.StatusCode) {
	t.Helper()
	select {
	case <-c.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("connection not closed")
	}
	if got := websocket.CloseStatus(c.err); got != code {
		t.Fatalf("close status = %v, want %v (err %v)", got, code, c.err)
	}
}

// bogusEntries returns n register entries with well-formed but unknown ids.
func bogusEntries(n int) []map[string]string {
	out := make([]map[string]string, n)
	for i := range out {
		out[i] = map[string]string{"share_id": fmt.Sprintf("bogus%07d", i), "owner_secret": "x"}
	}
	return out
}

func TestRegisterFrameShareLimit(t *testing.T) {
	e := newEnv(t)
	sh := e.create(0, false)
	c := e.dial()
	// Exactly 500 entries is allowed.
	entries := append(bogusEntries(499), map[string]string{"share_id": sh.ID, "owner_secret": sh.OwnerSecret})
	c.send(map[string]any{"type": "register", "shares": entries})
	acc, rej := ackLists(t, c.recv("register_ack"))
	if len(acc) != 1 || acc[0] != sh.ID || len(rej) != 499 {
		t.Fatalf("500 entries: accepted %d rejected %d", len(acc), len(rej))
	}
	// 501 entries (malformed ones count too) violate §5 and close the connection.
	entries = append(bogusEntries(500), map[string]string{"share_id": "x"})
	c.send(map[string]any{"type": "register", "shares": entries})
	waitClosed(t, c, websocket.StatusPolicyViolation)
	var ce websocket.CloseError
	if !errors.As(c.err, &ce) || !strings.Contains(ce.Reason, "500") {
		t.Fatalf("close reason = %v", c.err)
	}
	waitFor(t, "provider offline", func() bool { return e.hub.Online(sh.ID) == 0 && e.hub.ConnCount() == 0 })
}

func TestRegisterDoesNotEchoMalformedIDs(t *testing.T) {
	e := newEnv(t)
	sh := e.create(0, false)
	c := e.dial()
	long := strings.Repeat("<", 60) // 6 bytes each once JSON-escaped
	var entries []any
	for i := 0; i < 100; i++ {
		entries = append(entries, map[string]any{"share_id": fmt.Sprintf("%s%d", long, i), "owner_secret": "x"})
	}
	for i := 0; i < 300; i++ {
		entries = append(entries, map[string]any{"share_id": fmt.Sprintf("toolong%07d", i), "owner_secret": "x"})
	}
	entries = append(entries,
		map[string]any{"share_id": "short", "owner_secret": "x"},
		map[string]any{"share_id": sh.ID + "x", "owner_secret": sh.OwnerSecret},
		map[string]any{"share_id": "字字字字字字字字字字字字", "owner_secret": "x"},
		map[string]any{"share_id": 123456789012, "owner_secret": "x"},
		map[string]any{"owner_secret": "x"},
		"not an object",
		map[string]any{"share_id": sh.ID, "owner_secret": sh.OwnerSecret},
	)
	c.send(map[string]any{"type": "register", "shares": entries})
	acc, rej := ackLists(t, c.recv("register_ack"))
	if len(acc) != 1 || acc[0] != sh.ID || len(rej) != 0 {
		t.Fatalf("accepted %v, rejected %v", acc, rej)
	}
}

func TestRegisterRateLimit(t *testing.T) {
	e := newEnv(t)
	sh := e.create(0, false)

	// A provider with 1000 shares registers them in two 500-share frames on
	// connect and then pauses/resumes a few shares: within the limit.
	c := e.dial()
	c.send(map[string]any{"type": "register", "shares": bogusEntries(500)})
	c.recv("register_ack")
	c.send(map[string]any{"type": "register", "shares": bogusEntries(500)})
	c.recv("register_ack")
	for i := 0; i < 4; i++ {
		c.send(map[string]any{"type": "unregister", "share_ids": []string{sh.ID}})
		c.register(sh)
	}
	// 10 frames so far (the burst). The next one in the same second is over
	// the limit; frames arriving after that are not acted upon.
	c.send(map[string]any{"type": "unregister", "share_ids": []string{sh.ID}})
	waitClosed(t, c, websocket.StatusPolicyViolation)
	var ce websocket.CloseError
	if !errors.As(c.err, &ce) || !strings.Contains(ce.Reason, "rate") {
		t.Fatalf("close reason = %v", c.err)
	}

	// The bucket refills at one frame per second (fake clock).
	d := e.dial()
	for i := 0; i < 10; i++ {
		d.send(map[string]any{"type": "unregister", "share_ids": []string{}})
	}
	d.send(`{"type":"ping"}`) // frames are handled in order: the burst is spent
	d.recv("pong")
	e.clk.Advance(time.Second)
	d.register(sh) // the refilled token
	d.send(`{"type":"ping"}`)
	d.recv("pong")
	if e.hub.Online(sh.ID) != 1 {
		t.Fatal("register after refill not applied")
	}
	d.send(map[string]any{"type": "unregister", "share_ids": []string{sh.ID}})
	waitClosed(t, d, websocket.StatusPolicyViolation)
	if e.hub.Online(sh.ID) != 0 {
		t.Fatal("rate-limited connection still routed")
	}

	// Other frame types are not limited.
	f := e.dial()
	for i := 0; i < 30; i++ {
		f.send(`{"type":"ping"}`)
		f.recv("pong")
	}
}

func TestChallengeProviderBusyAtPendingCap(t *testing.T) {
	e := newEnv(t, func(o *envOpts) {
		o.hub.MaxPendingPerConn = 1
		o.cfg.ChallengeTimeout = 10 * time.Second
	})
	sh := e.create(0, false)
	p := e.dial()
	p.register(sh)
	got := p.serve(func(map[string]any) any { return nil }) // answers by hand below
	done := make(chan resp, 1)
	go func() { done <- e.challenge(sh, e.challengeBody("1", 0, 4095)) }()
	first := <-got

	// The only provider already has its maximum in flight: fail fast.
	start := time.Now()
	expect(t, e.challenge(sh, e.challengeBody("1", 0, 4095)), http.StatusTooManyRequests, "provider_busy")
	if time.Since(start) > 2*time.Second {
		t.Fatal("provider_busy must not wait")
	}
	// A second provider of the same share takes the overflow.
	q := e.dial()
	q.register(sh)
	q.serve(okReply(strings.Repeat("22", 20)))
	r := e.challenge(sh, e.challengeBody("1", 0, 4095))
	expect(t, r, http.StatusOK, "")
	if r.json(t)["sha1"] != strings.Repeat("22", 20) {
		t.Fatalf("overflow not routed to the free provider: %s", r.body)
	}

	p.send(map[string]any{"type": "challenge_result", "req_id": first["req_id"], "ok": true, "sha1": strings.Repeat("11", 20)})
	expect(t, <-done, http.StatusOK, "")
}

func TestIdleTimeoutIndependentOfPingInterval(t *testing.T) {
	e := newEnv(t, func(o *envOpts) {
		o.opts.PingInterval = time.Hour // no server pings during the test
		o.opts.IdleTimeout = 300 * time.Millisecond
	})
	// A client that keeps sending frames stays connected.
	active := e.dial()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			_ = active.c.Write(ctx, websocket.MessageText, []byte(`{"type":"ping"}`))
			cancel()
		}
	}()

	// A silent client is dropped IdleTimeout after connecting, not at the
	// next ping tick.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	silent, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(e.ts.URL, "http")+"/v1/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer silent.CloseNow()
	waitFor(t, "two connections", func() bool { return e.hub.ConnCount() == 2 })
	waitFor(t, "idle connection dropped", func() bool { return e.hub.ConnCount() == 1 })
	if d := time.Since(start); d < 250*time.Millisecond || d > 2*time.Second {
		t.Fatalf("idle connection dropped after %v, want ~300ms", d)
	}
	time.Sleep(500 * time.Millisecond)
	select {
	case <-active.closed:
		t.Fatalf("active connection dropped: %v", active.err)
	default:
	}
	if e.hub.ConnCount() != 1 {
		t.Fatal("active connection detached")
	}
}

func TestClientWebSocketPingCountsAsActivity(t *testing.T) {
	e := newEnv(t, func(o *envOpts) {
		o.opts.PingInterval = time.Hour
		o.opts.IdleTimeout = 300 * time.Millisecond
	})
	c := e.dial() // its read loop processes the server's pong replies
	for i := 0; i < 8; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err := c.c.Ping(ctx) // WebSocket control frame, not an app-level ping
		cancel()
		if err != nil {
			t.Fatalf("ping %d: %v", i, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if e.hub.ConnCount() != 1 {
		t.Fatal("client sending only WebSocket pings was treated as idle")
	}
}
