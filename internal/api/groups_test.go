package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// ---- group test helpers ----

type tGroup struct{ ID, OwnerID, OwnerSecret string }

type tMember struct{ ID, Secret string }

// groupEnv is newEnv with open group creation and relaxed group rate limits.
func groupEnv(t *testing.T, mods ...func(*envOpts)) *env {
	t.Helper()
	base := func(o *envOpts) {
		o.cfg.AllowOpenGroupCreate = true
		o.cfg.RateGroupCreatePerHr = 1e6
		o.cfg.RateGroupPostPerHr = 1e6
		o.cfg.RateGroupChallengePerHr = 1e6
	}
	return newEnv(t, append([]func(*envOpts){base}, mods...)...)
}

func createGroupBody() map[string]any {
	return map[string]any{"group_id": randomAlnum(12), "member_id": randomAlnum(12),
		"encrypted_profile": fakeManifest(100), "encrypted_member_profile": fakeManifest(60)}
}

func (e *env) newGroup() tGroup {
	e.t.Helper()
	body := createGroupBody()
	r := e.do("POST", "/v1/groups", body)
	expect(e.t, r, http.StatusCreated, "")
	sec, _ := r.json(e.t)["member_secret"].(string)
	return tGroup{ID: body["group_id"].(string), OwnerID: body["member_id"].(string), OwnerSecret: sec}
}

// gdo sends a group request authenticated with X-Member-Secret.
func (e *env) gdo(method, path, secret string, body any, hdr ...string) resp {
	e.t.Helper()
	return e.do(method, "/v1/groups/"+path, body, append([]string{"X-Member-Secret", secret}, hdr...)...)
}

func (e *env) invite(g tGroup) string {
	e.t.Helper()
	r := e.gdo("POST", g.ID+"/invites", g.OwnerSecret, map[string]any{"max_uses": 0})
	expect(e.t, r, http.StatusCreated, "")
	code, _ := r.json(e.t)["invite_code"].(string)
	return code
}

func (e *env) join(g tGroup, code, client string, hdr ...string) (tMember, resp) {
	e.t.Helper()
	mid := randomAlnum(12)
	r := e.do("POST", "/v1/groups/"+g.ID+"/join", map[string]any{"invite_code": code, "member_id": mid,
		"encrypted_member_profile": fakeManifest(60), "client_type": client}, hdr...)
	var m tMember
	if r.status == http.StatusCreated {
		sec, _ := r.json(e.t)["member_secret"].(string)
		m = tMember{ID: mid, Secret: sec}
	}
	return m, r
}

func (e *env) mustJoin(g tGroup, code, client string) tMember {
	e.t.Helper()
	m, r := e.join(g, code, client)
	expect(e.t, r, http.StatusCreated, "")
	return m
}

func (e *env) newPost(g tGroup, secret string) string {
	e.t.Helper()
	pid := randomAlnum(12)
	r := e.gdo("POST", g.ID+"/posts", secret, map[string]any{"post_id": pid,
		"encrypted_card": fakeManifest(80), "encrypted_manifest": fakeManifest(300)})
	expect(e.t, r, http.StatusCreated, "")
	return pid
}

func (w *wsClient) groupAuth(gid, secret string) map[string]any {
	w.t.Helper()
	w.send(map[string]any{"type": "group_auth",
		"groups": []map[string]string{{"group_id": gid, "member_secret": secret}}})
	return w.recv("group_auth_ack")
}

// recvEvent waits for a group_event of the given event_type.
func (w *wsClient) recvEvent(typ string) map[string]any {
	w.t.Helper()
	for {
		ev, _ := w.recv("group_event")["event"].(map[string]any)
		if ev["event_type"] == typ {
			return ev
		}
	}
}

// answer replies to every frame of type typ with reply(frame); a nil reply
// is not sent. Other frames are dropped.
func (w *wsClient) answer(typ string, reply func(map[string]any) any) {
	go func() {
		for {
			select {
			case m := <-w.frames:
				if m["type"] != typ {
					continue
				}
				if r := reply(m); r != nil {
					b, _ := json.Marshal(r)
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					_ = w.c.Write(ctx, websocket.MessageText, b)
					cancel()
				}
			case <-w.closed:
				return
			}
		}
	}()
}

func firstReason(t *testing.T, ack map[string]any) map[string]string {
	t.Helper()
	out := map[string]string{}
	rej, _ := ack["rejected"].([]any)
	for _, r := range rej {
		m := r.(map[string]any)
		key, _ := m["post_id"].(string)
		if key == "" {
			key, _ = m["group_id"].(string)
		}
		out[key], _ = m["reason"].(string)
	}
	return out
}

// ---- tests ----

func TestGroupCreateGate(t *testing.T) {
	e := newEnv(t)
	expect(t, e.do("POST", "/v1/groups", createGroupBody()), http.StatusForbidden, errGroupCreateDisabled)

	e = newEnv(t, func(o *envOpts) { o.cfg.GroupCreateToken = "tok-123"; o.cfg.RateGroupCreatePerHr = 2 })
	expect(t, e.do("POST", "/v1/groups", createGroupBody(), "X-Group-Create-Token", "nope"),
		http.StatusForbidden, errInvalidCreateToken)
	r := e.do("POST", "/v1/groups", createGroupBody(), "X-Group-Create-Token", "tok-123")
	expect(t, r, http.StatusCreated, "")
	if m := r.json(t); m["role"] != "owner" || m["profile_version"] != float64(1) {
		t.Fatalf("create = %v", m)
	}
	expect(t, e.do("POST", "/v1/groups", createGroupBody(), "X-Group-Create-Token", "tok-123"),
		http.StatusTooManyRequests, errRateLimited)
}

func TestGroupJoinAuthAndLockout(t *testing.T) {
	e := groupEnv(t, func(o *envOpts) { o.cfg.AuthFailPerHour = 3 })
	g := e.newGroup()
	code := e.invite(g)
	m := e.mustJoin(g, code, "web")

	me := e.gdo("GET", g.ID+"/me", m.Secret, nil)
	expect(t, me, http.StatusOK, "")
	if v := me.json(t); v["status"] != "active" || v["role"] != "member" || v["client_type"] != "web" {
		t.Fatalf("me = %v", v)
	}
	info := e.gdo("GET", g.ID, m.Secret, nil).json(t)
	if info["member_count"] != float64(2) || info["pending_count"] != float64(0) || info["post_count"] != float64(0) {
		t.Fatalf("group = %v", info)
	}
	expect(t, e.gdo("PATCH", g.ID, m.Secret, map[string]any{"max_posts": 3}), http.StatusForbidden, errOwnerOnly)
	expect(t, e.gdo("PATCH", g.ID, g.OwnerSecret, map[string]any{"max_posts": 501}), http.StatusBadRequest, errInvalidRequest)
	expect(t, e.gdo("GET", "Missing00000", m.Secret, nil), http.StatusNotFound, errGroupNotFound)

	ip := []string{"X-Real-Ip", "203.0.113.7"}
	for i := 0; i < 3; i++ {
		_, r := e.join(g, "WrongCode0000000", "web", ip...)
		expect(t, r, http.StatusForbidden, errInvalidInvite)
	}
	_, r := e.join(g, code, "web", ip...)
	expect(t, r, http.StatusTooManyRequests, errTooManyAttempts)
	// Other addresses are not affected.
	expect(t, e.gdo("GET", g.ID+"/me", "not-the-secret", nil), http.StatusForbidden, errInvalidMemberSecret)
	e.mustJoin(g, code, "plugin")
}

func TestGroupApprovalKickDissolve(t *testing.T) {
	e := groupEnv(t)
	g := e.newGroup()
	expect(t, e.gdo("PATCH", g.ID, g.OwnerSecret, map[string]any{"require_approval": true}), http.StatusOK, "")
	code := e.invite(g)
	m, r := e.join(g, code, "plugin")
	expect(t, r, http.StatusCreated, "")
	if r.json(t)["status"] != "pending" {
		t.Fatalf("join = %s", r.body)
	}
	expect(t, e.gdo("GET", g.ID+"/me", m.Secret, nil), http.StatusOK, "")
	expect(t, e.gdo("GET", g.ID, m.Secret, nil), http.StatusForbidden, errMemberPending)
	if e.gdo("GET", g.ID, g.OwnerSecret, nil).json(t)["pending_count"] != float64(1) {
		t.Fatal("owner must see the pending member")
	}
	expect(t, e.gdo("POST", g.ID+"/members/"+m.ID+"/approve", m.Secret, nil), http.StatusForbidden, errMemberPending)
	expect(t, e.gdo("POST", g.ID+"/members/"+m.ID+"/approve", g.OwnerSecret, nil), http.StatusNoContent, "")
	expect(t, e.gdo("POST", g.ID+"/members/"+m.ID+"/approve", g.OwnerSecret, nil), http.StatusConflict, errNotPending)
	expect(t, e.gdo("GET", g.ID, m.Secret, nil), http.StatusOK, "")

	expect(t, e.gdo("POST", g.ID+"/leave", g.OwnerSecret, nil), http.StatusConflict, errOwnerCannotLeave)
	expect(t, e.gdo("DELETE", g.ID+"/members/"+m.ID+"?revoke_invite=true", g.OwnerSecret, nil), http.StatusNoContent, "")
	expect(t, e.gdo("GET", g.ID, m.Secret, nil), http.StatusForbidden, errMemberKicked)
	_, r = e.join(g, code, "web")
	expect(t, r, http.StatusForbidden, errInvalidInvite)

	expect(t, e.gdo("DELETE", g.ID, g.OwnerSecret, nil), http.StatusNoContent, "")
	expect(t, e.gdo("GET", g.ID, g.OwnerSecret, nil), http.StatusGone, errGroupDissolved)
}

// GROUPS_PROTOCOL.md §9.2: a pending member may withdraw the join request with
// POST …/leave (the web page's "withdraw" button relies on this).
func TestGroupPendingMemberCanWithdraw(t *testing.T) {
	e := groupEnv(t)
	g := e.newGroup()
	expect(t, e.gdo("PATCH", g.ID, g.OwnerSecret, map[string]any{"require_approval": true}), http.StatusOK, "")
	m, r := e.join(g, e.invite(g), "web")
	expect(t, r, http.StatusCreated, "")
	if r.json(t)["status"] != "pending" {
		t.Fatalf("join = %s", r.body)
	}
	expect(t, e.gdo("POST", g.ID+"/leave", m.Secret, nil), http.StatusNoContent, "")
	if e.gdo("GET", g.ID, g.OwnerSecret, nil).json(t)["pending_count"] != float64(0) {
		t.Fatal("a withdrawn request must no longer count as pending")
	}
	expect(t, e.gdo("POST", g.ID+"/members/"+m.ID+"/approve", g.OwnerSecret, nil), http.StatusConflict, errNotPending)
	expect(t, e.gdo("GET", g.ID+"/me", m.Secret, nil), http.StatusForbidden, errMemberLeft)
	expect(t, e.gdo("POST", g.ID+"/leave", m.Secret, nil), http.StatusForbidden, errMemberLeft)
}

func TestGroupPostsAPI(t *testing.T) {
	e := groupEnv(t)
	g := e.newGroup()
	m := e.mustJoin(g, e.invite(g), "web")
	pid := e.newPost(g, g.OwnerSecret)

	list := e.gdo("GET", g.ID+"/posts?since_ver=0", m.Secret, nil).json(t)
	posts, _ := list["posts"].([]any)
	if len(posts) != 1 || list["posts_ver"] != float64(1) || list["reset"] != false {
		t.Fatalf("list = %v", list)
	}
	got := e.gdo("GET", g.ID+"/posts/"+pid, m.Secret, nil).json(t)
	if got["seq"] != float64(1) || got["revision"] != float64(1) || got["encrypted_manifest"] == "" ||
		got["online_seeders"] != float64(0) {
		t.Fatalf("post = %v", got)
	}
	upd := map[string]any{"revision": 2, "encrypted_card": fakeManifest(80), "encrypted_manifest": fakeManifest(310)}
	expect(t, e.gdo("PUT", g.ID+"/posts/"+pid, m.Secret, upd), http.StatusForbidden, errNotAuthor)
	expect(t, e.gdo("PUT", g.ID+"/posts/"+pid, g.OwnerSecret, upd), http.StatusOK, "")
	expect(t, e.gdo("PUT", g.ID+"/posts/"+pid, g.OwnerSecret, upd), http.StatusConflict, errVersionConflict)

	expect(t, e.gdo("POST", g.ID+"/posts/"+pid+"/report-invalid", m.Secret, nil), http.StatusNoContent, "")
	if p := e.gdo("GET", g.ID+"/posts/"+pid, m.Secret, nil).json(t); p["invalid_reports"] != float64(1) || p["my_report"] != true {
		t.Fatalf("report not visible: %v", p)
	}
	mine := e.newPost(g, m.Secret)
	expect(t, e.gdo("DELETE", g.ID+"/posts/"+pid, m.Secret, nil), http.StatusForbidden, errNotAuthor)
	expect(t, e.gdo("DELETE", g.ID+"/posts/"+mine, g.OwnerSecret, nil), http.StatusNoContent, "")
	list = e.gdo("GET", g.ID+"/posts?since_ver=3", m.Secret, nil).json(t)
	if del, _ := list["deleted_post_ids"].([]any); len(del) != 1 || del[0] != mine {
		t.Fatalf("incremental list = %v", list)
	}
	expect(t, e.gdo("GET", g.ID+"/posts?limit=0", m.Secret, nil), http.StatusBadRequest, errInvalidRequest)
}

func TestGroupHandoffToken(t *testing.T) {
	e := groupEnv(t)
	g := e.newGroup()
	code := e.invite(g)
	m1, m2 := e.mustJoin(g, code, "web"), e.mustJoin(g, code, "web")
	pid, other := e.newPost(g, g.OwnerSecret), e.newPost(g, g.OwnerSecret)
	token := func(m tMember) string {
		r := e.gdo("POST", g.ID+"/posts/"+pid+"/handoff-token", m.Secret, nil)
		expect(t, r, http.StatusOK, "")
		tok, _ := r.json(t)["handoff_token"].(string)
		return tok
	}
	tok1, tok2 := token(m1), token(m2)
	h := func(tok string) []string { return []string{"X-Handoff-Token", tok} }
	if v := e.do("GET", "/v1/groups/"+g.ID+"/posts/"+pid, nil, h(tok1)...).json(t); v["encrypted_manifest"] == "" {
		t.Fatalf("handoff get = %v", v)
	}
	expect(t, e.do("GET", "/v1/groups/"+g.ID+"/posts/"+other, nil, h(tok1)...), http.StatusForbidden, errInvalidHandoff)
	expect(t, e.do("GET", "/v1/groups/"+g.ID+"/members", nil, h(tok1)...), http.StatusForbidden, errInvalidMemberSecret)
	expect(t, e.do("GET", "/v1/groups/"+g.ID+"/posts/"+pid, nil, h(tok1+"0")...), http.StatusForbidden, errInvalidHandoff)

	expect(t, e.gdo("DELETE", g.ID+"/members/"+m1.ID, g.OwnerSecret, nil), http.StatusNoContent, "")
	expect(t, e.do("GET", "/v1/groups/"+g.ID+"/posts/"+pid, nil, h(tok1)...), http.StatusForbidden, errInvalidHandoff)
	expect(t, e.do("GET", "/v1/groups/"+g.ID+"/posts/"+pid, nil, h(tok2)...), http.StatusOK, "")
	e.clk.Advance(1801 * time.Second)
	expect(t, e.do("GET", "/v1/groups/"+g.ID+"/posts/"+pid, nil, h(tok2)...), http.StatusForbidden, errInvalidHandoff)
}

func TestGroupHandoffSlidingRefresh(t *testing.T) {
	e := groupEnv(t)
	g := e.newGroup()
	code := e.invite(g)
	m1, m2, m3 := e.mustJoin(g, code, "web"), e.mustJoin(g, code, "web"), e.mustJoin(g, code, "web")
	pid, other := e.newPost(g, g.OwnerSecret), e.newPost(g, g.OwnerSecret)

	issue := func(m tMember) (tok string, exp, maxExp int64) {
		r := e.gdo("POST", g.ID+"/posts/"+pid+"/handoff-token", m.Secret, nil)
		expect(t, r, http.StatusOK, "")
		v := r.json(t)
		tok, _ = v["handoff_token"].(string)
		exp = int64(v["expire_at"].(float64))
		maxExp = int64(v["max_expire_at"].(float64))
		return tok, exp, maxExp
	}
	refresh := func(p, tok string, hdr ...string) resp {
		return e.do("POST", "/v1/groups/"+g.ID+"/posts/"+p+"/handoff-refresh", nil,
			append([]string{"X-Handoff-Token", tok}, hdr...)...)
	}

	t0 := e.clk.Now().Unix()
	tok1, exp1, max1 := issue(m1)
	if exp1 != t0+handoffTTL || max1 != t0+handoffMaxTTL {
		t.Fatalf("unexpected initial expiry: exp=%d max=%d now=%d", exp1, max1, t0)
	}
	// GET /posts/{pid} authenticated with X-Handoff-Token exposes exact server handoff_expire_at / handoff_max_expire_at.
	gp := e.do("GET", "/v1/groups/"+g.ID+"/posts/"+pid, nil, "X-Handoff-Token", tok1)
	expect(t, gp, http.StatusOK, "")
	gpv := gp.json(t)
	if int64(gpv["handoff_expire_at"].(float64)) != exp1 || int64(gpv["handoff_max_expire_at"].(float64)) != max1 {
		t.Fatalf("expected GET /posts to return handoff expiry: %v", gpv)
	}
	// Member-secret GET omits handoff expiry fields.
	gpM := e.gdo("GET", g.ID+"/posts/"+pid, m1.Secret, nil)
	expect(t, gpM, http.StatusOK, "")
	if _, has := gpM.json(t)["handoff_expire_at"]; has {
		t.Fatalf("member-secret GET must omit handoff_expire_at")
	}

	// Kicked and left members lose refresh immediately WHILE their tokens are STILL UNEXPIRED (< 30m).
	tok2, _, _ := issue(m2)
	tok3, _, _ := issue(m3)
	e.clk.Advance(10 * time.Minute) // T+10m: both tok2 and tok3 still have 20m remaining!
	expect(t, e.gdo("DELETE", g.ID+"/members/"+m2.ID, g.OwnerSecret, nil), http.StatusNoContent, "")
	expect(t, refresh(pid, tok2), http.StatusForbidden, errInvalidHandoff)
	expect(t, e.do("GET", "/v1/groups/"+g.ID+"/posts/"+pid, nil, "X-Handoff-Token", tok2), http.StatusForbidden, errInvalidHandoff)
	expect(t, e.gdo("POST", g.ID+"/leave", m3.Secret, nil), http.StatusNoContent, "")
	expect(t, refresh(pid, tok3), http.StatusForbidden, errInvalidHandoff)

	// Advance another 15 minutes (T+25m): original tok1 still valid, sliding refresh extends +30m and updates last_seen_at (P2-3).
	e.clk.Advance(15 * time.Minute)
	r := refresh(pid, tok1)
	expect(t, r, http.StatusOK, "")
	rv := r.json(t)
	tok1b, _ := rv["handoff_token"].(string)
	exp1b := int64(rv["expire_at"].(float64))
	max1b := int64(rv["max_expire_at"].(float64))
	if tok1b == "" || tok1b == tok1 || max1b != max1 || exp1b != e.clk.Now().Unix()+handoffTTL {
		t.Fatalf("unexpected refresh result: %v", rv)
	}
	mem1, err := e.srv.store.GetMember(t.Context(), g.ID, m1.ID)
	if err != nil || mem1.LastSeenAt != e.clk.Now().Unix() {
		t.Fatalf("expected handoff-refresh to update last_seen_at=%d, got %v err=%v", e.clk.Now().Unix(), mem1, err)
	}

	// Wrong post id or missing/forged token rejected.
	expect(t, refresh(other, tok1b), http.StatusForbidden, errInvalidHandoff)
	expect(t, e.do("POST", "/v1/groups/"+g.ID+"/posts/"+pid+"/handoff-refresh", nil), http.StatusForbidden, errInvalidHandoff)

	// Advance another 10 minutes (35m total): original tok1 expired, refreshed tok1b works!
	e.clk.Advance(10 * time.Minute)
	expect(t, e.do("GET", "/v1/groups/"+g.ID+"/posts/"+pid, nil, "X-Handoff-Token", tok1), http.StatusForbidden, errInvalidHandoff)
	expect(t, refresh(pid, tok1), http.StatusForbidden, errInvalidHandoff)
	expect(t, e.do("GET", "/v1/groups/"+g.ID+"/posts/"+pid, nil, "X-Handoff-Token", tok1b), http.StatusOK, "")

	// Keep sliding within the 30m window until the final refresh clamps to max_exp (24h).
	// At this point now = t0 + 35m and tok1b expires at t0 + 55m (20m left).
	e.clk.Advance(15 * time.Minute) // t0 + 50m (5m left)
	rr0 := refresh(pid, tok1b)
	expect(t, rr0, http.StatusOK, "")
	curTok, _ := rr0.json(t)["handoff_token"].(string)
	var lastExp int64
	for i := 0; i < 49; i++ {
		e.clk.Advance(28 * time.Minute) // t0 + 50m + 49*28m = t0 + 1422m (< 1440m)
		rr := refresh(pid, curTok)
		expect(t, rr, http.StatusOK, "")
		v := rr.json(t)
		curTok, _ = v["handoff_token"].(string)
		lastExp = int64(v["expire_at"].(float64))
		if int64(v["max_expire_at"].(float64)) != max1 {
			t.Fatalf("max_expire_at drifted on iter %d: %v", i, v)
		}
		if lastExp > max1 {
			t.Fatalf("expire_at exceeded max_expire_at: %v", v)
		}
	}
	if lastExp != max1 {
		t.Fatalf("expected final refresh to clamp expire_at=%d to max_exp=%d", lastExp, max1)
	}
	// Advance past 24h ceiling (t0 + 1441m): token expires and cannot be refreshed anymore.
	e.clk.Advance(19 * time.Minute)
	expect(t, e.do("GET", "/v1/groups/"+g.ID+"/posts/"+pid, nil, "X-Handoff-Token", curTok), http.StatusForbidden, errInvalidHandoff)
	expect(t, refresh(pid, curTok), http.StatusForbidden, errInvalidHandoff)

	// Legacy token (no max_exp) works until exp and never extends past original exp.
	nowLegacy := e.clk.Now().Unix()
	legacyExp := nowLegacy + 600
	legacyTok := e.srv.groups.signHandoff(g.ID, pid, m1.ID, legacyExp, 0)
	lr := refresh(pid, legacyTok)
	expect(t, lr, http.StatusOK, "")
	if int64(lr.json(t)["expire_at"].(float64)) != legacyExp {
		t.Fatalf("legacy token must not extend beyond original exp: %v", lr.json(t))
	}

	// P1-9: Deleting a post immediately invalidates refresh AND purges provider_refs so stale feedback has zero side effects.
	seeder := e.mustJoin(g, e.invite(g), "plugin")
	sc := e.dial()
	sc.groupAuth(g.ID, seeder.Secret)
	sc.send(map[string]any{"type": "group_register", "groups": []any{map[string]any{
		"group_id": g.ID, "posts": []any{map[string]any{"post_id": pid, "revision": 1, "items": "all"}},
	}}})
	sc.recv("group_register_ack")
	sc.answer("group_challenge", func(f map[string]any) any {
		return map[string]any{"type": "challenge_result", "req_id": f["req_id"], "ok": true, "sha1": strings.Repeat("b", 40)}
	})
	freshTok, _, _ := issue(m1)
	chResp := e.do("POST", "/v1/groups/"+g.ID+"/posts/"+pid+"/challenge", map[string]any{
		"item_id": "1", "start": 0, "end": 4095, "ts": e.clk.Now().Unix(), "mac": strings.Repeat("a", 64),
	}, "X-Handoff-Token", freshTok)
	expect(t, chResp, http.StatusOK, "")
	staleRef, _ := chResp.json(t)["provider_ref"].(string)
	if staleRef == "" {
		t.Fatalf("expected non-empty provider_ref")
	}

	expect(t, e.gdo("DELETE", g.ID+"/posts/"+pid, g.OwnerSecret, nil), http.StatusNoContent, "")
	expect(t, refresh(pid, freshTok), http.StatusNotFound, errPostNotFound)
	// Feedback on deleted post stays 204 but DropPosts + handleFeedback produce zero quarantine / zero alert.
	expect(t, e.do("POST", "/v1/groups/"+g.ID+"/posts/"+pid+"/challenge-feedback",
		map[string]any{"provider_ref": staleRef}, "X-Handoff-Token", freshTok), http.StatusNoContent, "")
	if bad, alert := e.srv.groups.gh.Feedback(g.ID, pid, staleRef, m1.ID); bad != "" || alert {
		t.Fatalf("expected deleted post provider_ref to be purged, got bad=%q alert=%v", bad, alert)
	}
}

func TestGroupHandoffRefreshRateLimitAndForgedLockout(t *testing.T) {
	e := groupEnv(t, func(o *envOpts) { o.cfg.AuthFailPerHour = 2 })
	g := e.newGroup()
	m := e.mustJoin(g, e.invite(g), "web")
	pid := e.newPost(g, g.OwnerSecret)
	r := e.gdo("POST", g.ID+"/posts/"+pid+"/handoff-token", m.Secret, nil)
	expect(t, r, http.StatusOK, "")
	tok, _ := r.json(t)["handoff_token"].(string)
	ip := "198.51.100.77"

	// Forged token on handoff-refresh triggers (gid, IP) lockout after AuthFailPerHour attempts.
	forged := tok[:len(tok)-1] + map[bool]string{true: "1", false: "0"}[tok[len(tok)-1] == '0']
	for i := 0; i < 2; i++ {
		expect(t, e.do("POST", "/v1/groups/"+g.ID+"/posts/"+pid+"/handoff-refresh", nil,
			"X-Handoff-Token", forged, "X-Real-Ip", ip), http.StatusForbidden, errInvalidHandoff)
	}
	expect(t, e.do("POST", "/v1/groups/"+g.ID+"/posts/"+pid+"/handoff-refresh", nil,
		"X-Handoff-Token", forged, "X-Real-Ip", ip), http.StatusTooManyRequests, errTooManyAttempts)

	// Valid refreshes from a clean IP hit per-member cmdLimit (30/min) cleanly with 429 rate_limited.
	cleanIP := "198.51.100.78"
	cur := tok
	for i := 0; i < commandsPerMinute; i++ {
		rr := e.do("POST", "/v1/groups/"+g.ID+"/posts/"+pid+"/handoff-refresh", nil,
			"X-Handoff-Token", cur, "X-Real-Ip", cleanIP)
		expect(t, rr, http.StatusOK, "")
		cur, _ = rr.json(t)["handoff_token"].(string)
	}
	expect(t, e.do("POST", "/v1/groups/"+g.ID+"/posts/"+pid+"/handoff-refresh", nil,
		"X-Handoff-Token", cur, "X-Real-Ip", cleanIP), http.StatusTooManyRequests, errRateLimited)
}

// Only forged tokens count towards the (gid, IP) lockout: a userscript that
// keeps retrying with an authentic but expired token must not lock the
// address (and with it the web page and plugin) out of the whole group.
func TestGroupHandoffLockoutOnlyForForgedTokens(t *testing.T) {
	e := groupEnv(t, func(o *envOpts) { o.cfg.AuthFailPerHour = 2 })
	g := e.newGroup()
	m := e.mustJoin(g, e.invite(g), "web")
	pid := e.newPost(g, g.OwnerSecret)
	r := e.gdo("POST", g.ID+"/posts/"+pid+"/handoff-token", m.Secret, nil)
	expect(t, r, http.StatusOK, "")
	tok, _ := r.json(t)["handoff_token"].(string)
	ip := "198.51.100.9"
	get := func(token string) resp {
		return e.do("GET", "/v1/groups/"+g.ID+"/posts/"+pid, nil, "X-Handoff-Token", token, "X-Real-Ip", ip)
	}
	e.clk.Advance(1801 * time.Second)
	for i := 0; i < 5; i++ {
		expect(t, get(tok), http.StatusForbidden, errInvalidHandoff)
	}
	expect(t, e.do("GET", "/v1/groups/"+g.ID+"/me", nil, "X-Member-Secret", m.Secret, "X-Real-Ip", ip),
		http.StatusOK, "")
	forged := tok[:len(tok)-1] + map[bool]string{true: "1", false: "0"}[tok[len(tok)-1] == '0']
	for i := 0; i < 2; i++ {
		expect(t, get(forged), http.StatusForbidden, errInvalidHandoff)
	}
	expect(t, get(forged), http.StatusTooManyRequests, errTooManyAttempts)
}

func TestGroupWSChallenge(t *testing.T) {
	e := groupEnv(t)
	g := e.newGroup()
	seeder := e.mustJoin(g, e.invite(g), "plugin")
	pid, pid2 := e.newPost(g, g.OwnerSecret), e.newPost(g, g.OwnerSecret)

	c := e.dial()
	ack := c.groupAuth(g.ID, seeder.Secret)
	acc, _ := ack["accepted"].([]any)
	if len(acc) != 1 || acc[0].(map[string]any)["posts_ver"] != float64(2) || acc[0].(map[string]any)["role"] != "member" {
		t.Fatalf("auth ack = %v", ack)
	}
	unknown := randomAlnum(12)
	c.send(map[string]any{"type": "group_register", "groups": []any{map[string]any{"group_id": g.ID,
		"posts": []any{
			map[string]any{"post_id": pid, "revision": 1, "items": "1-3"},
			map[string]any{"post_id": pid2, "revision": 3, "items": "all"},
			map[string]any{"post_id": unknown, "revision": 1, "items": "all"},
			map[string]any{"post_id": pid2, "revision": 1, "items": "1-1"},
		}}}})
	reasons := firstReason(t, c.recv("group_register_ack"))
	if reasons[unknown] != "not_found" || reasons[pid2] != "bad_items" || reasons[pid] != "" {
		t.Fatalf("register reasons = %v", reasons)
	}
	const sha = "0123456789abcdef0123456789abcdef01234567"
	c.answer("group_challenge", func(f map[string]any) any {
		return map[string]any{"type": "challenge_result", "req_id": f["req_id"], "ok": true, "sha1": sha}
	})
	body := func(item string) map[string]any {
		return map[string]any{"item_id": item, "start": 0, "end": 9, "ts": e.clk.Now().Unix(), "mac": randHex(64)}
	}
	r := e.gdo("POST", g.ID+"/posts/"+pid+"/challenge", g.OwnerSecret, body("2"))
	expect(t, r, http.StatusOK, "")
	res := r.json(t)
	ref, _ := res["provider_ref"].(string)
	if res["sha1"] != sha || len(ref) != 22 {
		t.Fatalf("challenge = %v", res)
	}
	if on, _ := e.gdo("GET", g.ID+"/posts", g.OwnerSecret, nil).json(t)["online"].(map[string]any); on[pid] != float64(1) {
		t.Fatalf("online = %v", on)
	}
	expect(t, e.gdo("POST", g.ID+"/posts/"+pid+"/challenge", g.OwnerSecret, body("5")), http.StatusServiceUnavailable, errSeedOffline)
	expect(t, e.gdo("POST", g.ID+"/posts/"+pid+"/challenge", g.OwnerSecret, body("01")), http.StatusBadRequest, errInvalidRequest)
	expect(t, e.gdo("POST", g.ID+"/posts/"+unknown+"/challenge", g.OwnerSecret, body("1")), http.StatusNotFound, errPostNotFound)

	fb := map[string]any{"provider_ref": ref}
	expect(t, e.gdo("POST", g.ID+"/posts/"+pid+"/challenge-feedback", g.OwnerSecret, fb), http.StatusNoContent, "")
	expect(t, e.gdo("POST", g.ID+"/posts/"+pid+"/challenge-feedback", g.OwnerSecret,
		map[string]any{"provider_ref": "unknown"}), http.StatusNoContent, "")
	// The only seeder is quarantined for this post now.
	expect(t, e.gdo("POST", g.ID+"/posts/"+pid+"/challenge", g.OwnerSecret, body("2")), http.StatusServiceUnavailable, errSeedOffline)
}

func TestGroupEventsRevokeAndCommands(t *testing.T) {
	e := groupEnv(t)
	g := e.newGroup()
	code := e.invite(g)
	owner := e.dial()
	if acc, _ := owner.groupAuth(g.ID, g.OwnerSecret)["accepted"].([]any); len(acc) != 1 {
		t.Fatal("owner auth failed")
	}
	web := e.mustJoin(g, code, "web")
	if ev := owner.recvEvent("member_joined"); ev["ref_id"] != web.ID {
		t.Fatalf("event = %v", ev)
	}
	wc := e.dial()
	if rej := firstReason(t, wc.groupAuth(g.ID, web.Secret)); rej[g.ID] != "not_plugin" {
		t.Fatalf("web member over websocket: %v", rej)
	}
	expect(t, e.gdo("POST", g.ID+"/bind-codes", web.Secret, map[string]any{"encrypted_bind": fakeManifest(60)}),
		http.StatusBadRequest, errInvalidRequest)

	plug := e.mustJoin(g, code, "plugin")
	pc := e.dial()
	pc.groupAuth(g.ID, plug.Secret)
	reply := fakeManifest(60)
	pc.answer("group_cmd", func(f map[string]any) any {
		return map[string]any{"type": "group_cmd_result", "req_id": f["req_id"], "encrypted_reply": reply}
	})
	cmd := func(secret, target string) resp {
		return e.gdo("POST", g.ID+"/commands", secret, map[string]any{"target_member_id": target,
			"cmd_id": randHex(16), "encrypted_cmd": fakeManifest(60)})
	}
	r := cmd(g.OwnerSecret, plug.ID)
	expect(t, r, http.StatusOK, "")
	if r.json(t)["encrypted_reply"] != reply {
		t.Fatalf("command reply = %s", r.body)
	}
	expect(t, cmd(g.OwnerSecret, web.ID), http.StatusServiceUnavailable, errTargetOffline)
	expect(t, cmd(plug.Secret, g.OwnerID), http.StatusForbidden, errOwnerOnly)

	expect(t, e.gdo("POST", g.ID+"/bind-codes", plug.Secret, map[string]any{"encrypted_bind": fakeManifest(60)}),
		http.StatusNoContent, "")
	owner.recvEvent("bind_code_registered")
	codes, _ := e.gdo("GET", g.ID+"/bind-codes", g.OwnerSecret, nil).json(t)["bind_codes"].([]any)
	if len(codes) != 1 {
		t.Fatalf("bind codes = %v", codes)
	}
	expect(t, e.gdo("GET", g.ID+"/bind-codes", plug.Secret, nil), http.StatusForbidden, errOwnerOnly)

	// Member-visible events never include owner-only ones.
	evs, _ := e.gdo("GET", g.ID+"/events?after_id=0", web.Secret, nil).json(t)["events"].([]any)
	for _, ev := range evs {
		if typ := ev.(map[string]any)["event_type"]; typ == "bind_code_registered" || typ == "member_pending" {
			t.Fatalf("owner-only event leaked to a member: %v", ev)
		}
	}

	victim := e.mustJoin(g, code, "plugin")
	vc := e.dial()
	vc.groupAuth(g.ID, victim.Secret)
	expect(t, e.gdo("DELETE", g.ID+"/members/"+victim.ID, g.OwnerSecret, nil), http.StatusNoContent, "")
	if f := vc.recv("group_revoked"); f["reason"] != "kicked" || f["group_id"] != g.ID {
		t.Fatalf("revoked = %v", f)
	}
	owner.recvEvent("member_kicked")

	logs := e.logs.String()
	for _, secret := range []string{g.OwnerSecret, web.Secret, plug.Secret, victim.Secret, code, reply} {
		if secret != "" && strings.Contains(logs, secret) {
			t.Fatalf("logs leak a secret or ciphertext")
		}
	}
}
