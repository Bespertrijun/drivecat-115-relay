package hub

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	ghGroup = "Gr0up1Abc2De"
	ghPost  = "P0st1Xyz2Abc"
	ghSHA1  = "0123456789abcdef0123456789abcdef01234567"
)

type ghClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *ghClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *ghClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func ghSetup(t *testing.T, ho Options, o GroupOptions) (*Hub, *GroupHub) {
	t.Helper()
	h := New(ho)
	t.Cleanup(h.Close)
	return h, NewGroupHub(h, o)
}

func ghConn(t *testing.T, h *Hub, g *GroupHub, gid, mid, role string) *Conn {
	t.Helper()
	c, err := h.Attach("192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Auth(c, gid, mid, role); err != nil {
		t.Fatal(err)
	}
	return c
}

func ghRegister(t *testing.T, g *GroupHub, c *Conn, gid, pid, items string) {
	t.Helper()
	set, ok := ParseItemSet(items)
	if !ok {
		t.Fatalf("bad items %q", items)
	}
	if reason := g.Register(c, gid, pid, 1, set); reason != "" {
		t.Fatalf("register %s: %s", pid, reason)
	}
}

type ghAnswer func(groupChallengeFrame) (Result, bool)

func ghOK(groupChallengeFrame) (Result, bool)     { return Result{OK: true, SHA1: ghSHA1}, true }
func ghSilent(groupChallengeFrame) (Result, bool) { return Result{}, false }
func ghFail(code string) ghAnswer {
	return func(groupChallengeFrame) (Result, bool) { return Result{Code: code, Message: code + " msg"}, true }
}

// ghSeeder authenticates a connection, claims ghPost with items and answers
// its group challenges with answer (false = stay silent). It returns the
// connection and the number of challenges it received.
func ghSeeder(t *testing.T, h *Hub, g *GroupHub, mid, items string, answer ghAnswer) (*Conn, *atomic.Int32) {
	t.Helper()
	c := ghConn(t, h, g, ghGroup, mid, "member")
	ghRegister(t, g, c, ghGroup, ghPost, items)
	var n atomic.Int32
	go func() {
		for {
			select {
			case <-c.Done():
				return
			case b := <-c.Send():
				var f groupChallengeFrame
				if json.Unmarshal(b, &f) != nil || f.Type != "group_challenge" {
					continue
				}
				n.Add(1)
				if res, ok := answer(f); ok {
					h.Deliver(c, f.ReqID, res)
				}
			}
		}
	}()
	return c, &n
}

func ghReq(item int64, avoid ...string) GroupChallenge {
	return GroupChallenge{GroupID: ghGroup, PostID: ghPost, ItemID: strconv.FormatInt(item, 10), Item: item,
		Start: 0, End: 9, TS: 1, MAC: "m", Avoid: avoid}
}

func ghEventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func ghNext(t *testing.T, c *Conn) map[string]any {
	t.Helper()
	select {
	case b := <-c.Send():
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	case <-time.After(time.Second):
		t.Fatal("expected a frame")
	}
	return nil
}

func ghNoFrame(t *testing.T, c *Conn) {
	t.Helper()
	select {
	case b := <-c.Send():
		t.Fatalf("unexpected frame %s", b)
	default:
	}
}

func ghAlive(t *testing.T, c *Conn) {
	t.Helper()
	select {
	case <-c.Done():
		t.Fatal("connection must not be detached")
	default:
	}
}

func TestItemSetVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "group_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		ItemIDs []struct {
			ID    string `json:"id"`
			Valid bool   `json:"valid"`
		} `json:"item_ids"`
		RangesDecode []struct {
			Input    string `json:"input"`
			Expected struct {
				All      bool       `json:"all"`
				Error    string     `json:"error"`
				Segments [][2]int64 `json:"segments"`
			} `json:"expected"`
		} `json:"ranges_decode"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.ItemIDs) == 0 || len(v.RangesDecode) == 0 {
		t.Fatal("vectors missing")
	}
	for _, tc := range v.ItemIDs {
		if _, ok := ParseItemID(tc.ID); ok != tc.Valid {
			t.Errorf("ParseItemID(%q) = %v, want %v", tc.ID, ok, tc.Valid)
		}
	}
	for _, tc := range v.RangesDecode {
		set, ok := ParseItemSet(tc.Input)
		name := tc.Input
		if len(name) > 40 {
			name = name[:40] + "…"
		}
		switch {
		case tc.Expected.Error != "":
			if ok {
				t.Errorf("ParseItemSet(%q) accepted, want %s", name, tc.Expected.Error)
			}
		case !ok || set.All != tc.Expected.All || !reflect.DeepEqual(set.segs, tc.Expected.Segments):
			t.Errorf("ParseItemSet(%q) = %+v, %v; want %+v", name, set, ok, tc.Expected)
		}
	}
}

func TestItemSetHas(t *testing.T) {
	set, ok := ParseItemSet("1-3,5,7-8")
	if !ok {
		t.Fatal("parse failed")
	}
	for id, want := range map[int64]bool{0: false, 1: true, 3: true, 4: false, 5: true, 6: false, 7: true, 8: true, 9: false} {
		if set.Has(id) != want {
			t.Errorf("Has(%d) = %v", id, !want)
		}
	}
	if all, _ := ParseItemSet("all"); !all.Has(MaxItemID) {
		t.Error("all must cover every id")
	}
}

func TestGroupMembership(t *testing.T) {
	h, g := ghSetup(t, Options{}, GroupOptions{MaxGroupsPerConn: 2, MaxPostsPerConn: 2})
	const gA, gB, gC = "GroupA000001", "GroupB000001", "GroupC000001"
	c := ghConn(t, h, g, gA, "memberA00001", "member")
	if err := g.Auth(c, gA, "memberA00001", "member"); err != nil {
		t.Fatalf("repeated auth must be idempotent: %v", err)
	}
	if err := g.Auth(c, gB, "memberB00001", "owner"); err != nil {
		t.Fatal(err)
	}
	if err := g.Auth(c, gC, "memberC00001", "member"); !errors.Is(err, ErrTooManyGroups) {
		t.Fatalf("group limit: %v", err)
	}
	all, _ := ParseItemSet("all")
	if r := g.Register(c, gC, "PostC0000001", 1, all); r != "not_authed" {
		t.Fatalf("register unauthenticated group: %q", r)
	}
	ghRegister(t, g, c, gA, "PostA0000001", "all")
	ghRegister(t, g, c, gA, "PostA0000002", "1-3")
	ghRegister(t, g, c, gA, "PostA0000002", "5") // replaces, takes no new slot
	if r := g.Register(c, gA, "PostA0000003", 1, all); r != "too_many_posts" {
		t.Fatalf("post limit: %q", r)
	}

	c2 := ghConn(t, h, g, gA, "memberA00001", "member")
	ghRegister(t, g, c2, gA, "PostA0000001", "all")
	if n := g.Seeders(gA, "PostA0000001"); n != 1 {
		t.Fatalf("two connections of one member = %d seeders", n)
	}
	if got := g.SeedersByPost(gA); !reflect.DeepEqual(got, map[string]int{"PostA0000001": 1, "PostA0000002": 1}) {
		t.Fatalf("seeders by post = %v", got)
	}

	// Re-authenticating as another member drops c's claims in that group.
	if err := g.Auth(c, gA, "memberZ00001", "member"); err != nil {
		t.Fatal(err)
	}
	if mid, _, ok := g.Membership(c, gA); !ok || mid != "memberZ00001" {
		t.Fatalf("membership = %q %v", mid, ok)
	}
	if got := g.SeedersByPost(gA); !reflect.DeepEqual(got, map[string]int{"PostA0000001": 1}) {
		t.Fatalf("after re-auth = %v", got)
	}
	if got := g.OnlineMembers(gA); !reflect.DeepEqual(got, map[string]bool{"memberA00001": true, "memberZ00001": true}) {
		t.Fatalf("online = %v", got)
	}
	g.SetRole(gA, "memberZ00001", "owner")
	if _, role, _ := g.Membership(c, gA); role != "owner" {
		t.Fatalf("role = %q", role)
	}

	g.Unregister(c2, gA, []string{"PostA0000001"}, false)
	if _, _, ok := g.Membership(c2, gA); !ok || g.Seeders(gA, "PostA0000001") != 0 {
		t.Fatal("unregister of one post must keep the authentication")
	}
	g.Unregister(c2, gA, nil, true)
	if _, _, ok := g.Membership(c2, gA); ok {
		t.Fatal("unregister all must drop the authentication")
	}
}

func TestGroupRevokeAndDropPosts(t *testing.T) {
	h, g := ghSetup(t, Options{}, GroupOptions{})
	owner := ghConn(t, h, g, ghGroup, "ownerMid0001", "owner")
	mem := ghConn(t, h, g, ghGroup, "memberMid001", "member")
	ghRegister(t, g, owner, ghGroup, ghPost, "all")
	ghRegister(t, g, mem, ghGroup, ghPost, "all")

	g.Revoke(ghGroup, "memberMid001", "kicked")
	if f := ghNext(t, mem); f["type"] != "group_revoked" || f["reason"] != "kicked" || f["group_id"] != ghGroup {
		t.Fatalf("frame = %v", f)
	}
	ghNoFrame(t, owner)
	ghAlive(t, mem)
	if _, _, ok := g.Membership(mem, ghGroup); ok || g.Seeders(ghGroup, ghPost) != 1 {
		t.Fatal("kicked member must lose authentication and routes")
	}

	// A revision upgrade (BumpPost) drops routes of older revisions only and
	// refuses a stale re-registration (2.8).
	all := ItemSet{All: true}
	g.BumpPost(ghGroup, ghPost, 2)
	if _, _, ok := g.Membership(owner, ghGroup); !ok || g.Seeders(ghGroup, ghPost) != 0 {
		t.Fatal("BumpPost must clear stale routes but keep authentication")
	}
	if r := g.Register(owner, ghGroup, ghPost, 1, all); r != "stale_revision" {
		t.Fatalf("stale re-register: %q", r)
	}
	if r := g.Register(owner, ghGroup, ghPost, 2, all); r != "" || g.Seeders(ghGroup, ghPost) != 1 {
		t.Fatalf("re-register at the new revision: %q, seeders = %d", r, g.Seeders(ghGroup, ghPost))
	}
	// A seeder already on the newest revision keeps its route on a late notice.
	g.BumpPost(ghGroup, ghPost, 2)
	if g.Seeders(ghGroup, ghPost) != 1 {
		t.Fatal("BumpPost must keep claims at the current revision")
	}

	// DropPosts marks a post deleted: it cannot be re-registered (2.8).
	ghRegister(t, g, owner, ghGroup, "DeletedPost1", "all")
	g.DropPosts(ghGroup, "DeletedPost1")
	if _, _, ok := g.Membership(owner, ghGroup); !ok || g.Seeders(ghGroup, "DeletedPost1") != 0 {
		t.Fatal("DropPosts must clear routes but keep authentication")
	}
	if r := g.Register(owner, ghGroup, "DeletedPost1", 1, all); r != "not_found" {
		t.Fatalf("re-register of a deleted post: %q", r)
	}

	g.Revoke(ghGroup, "", "dissolved")
	if f := ghNext(t, owner); f["reason"] != "dissolved" {
		t.Fatalf("frame = %v", f)
	}
	if len(g.OnlineMembers(ghGroup)) != 0 || g.Seeders(ghGroup, ghPost) != 0 {
		t.Fatal("dissolve must drop everyone")
	}
}

func TestGroupDetachCleansUp(t *testing.T) {
	h, g := ghSetup(t, Options{}, GroupOptions{})
	c, _ := ghSeeder(t, h, g, "memberMid001", "all", ghOK)
	res, err := g.Challenge(context.Background(), ghReq(1), time.Second)
	if err != nil || !res.OK {
		t.Fatalf("challenge = %+v, %v", res, err)
	}
	h.Detach(c)
	ghEventually(t, "group state cleanup", func() bool {
		return g.Seeders(ghGroup, ghPost) == 0 && len(g.OnlineMembers(ghGroup)) == 0
	})
	if bad, _ := g.Feedback(ghGroup, ghPost, res.ProviderRef, "reporter0001"); bad != "" {
		t.Fatal("provider refs of a detached connection must be dropped")
	}
	if err := g.Auth(c, ghGroup, "memberMid001", "member"); !errors.Is(err, ErrProviderGone) {
		t.Fatalf("auth after detach: %v", err)
	}
}

func TestGroupChallengeFallback(t *testing.T) {
	h, g := ghSetup(t, Options{}, GroupOptions{})
	_, a := ghSeeder(t, h, g, "seederA00001", "all", ghFail("clock_skew"))
	_, b := ghSeeder(t, h, g, "seederB00001", "all", ghOK)
	res, err := g.Challenge(context.Background(), ghReq(2), 5*time.Second)
	if err != nil || !res.OK || res.SHA1 != ghSHA1 || len(res.ProviderRef) != 22 || a.Load() != 1 || b.Load() != 1 {
		t.Fatalf("res = %+v, err = %v, asked a=%d b=%d", res, err, a.Load(), b.Load())
	}
	if h.PendingCount() != 0 {
		t.Fatalf("pending = %d", h.PendingCount())
	}
}

func TestGroupChallengeTerminalCodes(t *testing.T) {
	for _, code := range []string{"rejected", "bad_request"} {
		h, g := ghSetup(t, Options{}, GroupOptions{})
		_, a := ghSeeder(t, h, g, "seederA00001", "all", ghFail(code))
		_, b := ghSeeder(t, h, g, "seederB00001", "all", ghOK)
		res, err := g.Challenge(context.Background(), ghReq(1), 5*time.Second)
		if err != nil || res.OK || res.Code != code || res.ProviderRef != "" || a.Load() != 1 || b.Load() != 0 {
			t.Errorf("%s: res = %+v, err = %v, asked a=%d b=%d", code, res, err, a.Load(), b.Load())
		}
	}
}

func TestGroupChallengeBestFailure(t *testing.T) {
	h, g := ghSetup(t, Options{}, GroupOptions{})
	var counts []*atomic.Int32
	for i, ans := range []ghAnswer{ghFail("not_found"), ghFail("limit_exceeded"), ghFail("busy"),
		func(groupChallengeFrame) (Result, bool) { return Result{Malformed: true}, true }} {
		_, n := ghSeeder(t, h, g, "seeder"+strconv.Itoa(i)+"0000000", "all", ans)
		counts = append(counts, n)
	}
	res, err := g.Challenge(context.Background(), ghReq(1), 5*time.Second)
	if err != nil || res.OK || res.Code != "limit_exceeded" || res.Message != "limit_exceeded msg" {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
	for i, n := range counts {
		if n.Load() != 1 {
			t.Errorf("seeder %d asked %d times", i, n.Load())
		}
	}
}

func TestGroupChallengeAttemptTimeout(t *testing.T) {
	h, g := ghSetup(t, Options{}, GroupOptions{AttemptTimeout: 50 * time.Millisecond, MinRemaining: 10 * time.Millisecond})
	_, a := ghSeeder(t, h, g, "seederA00001", "all", ghSilent)
	_, b := ghSeeder(t, h, g, "seederB00001", "all", ghOK)
	start := time.Now()
	res, err := g.Challenge(context.Background(), ghReq(1), 2*time.Second)
	if err != nil || !res.OK || a.Load() != 1 || b.Load() != 1 || time.Since(start) > time.Second {
		t.Fatalf("res = %+v, err = %v, a=%d b=%d, took %v", res, err, a.Load(), b.Load(), time.Since(start))
	}
	if h.PendingCount() != 0 {
		t.Fatalf("timed-out request left pending: %d", h.PendingCount())
	}

	// Not enough budget left for a second seeder.
	h2, g2 := ghSetup(t, Options{}, GroupOptions{AttemptTimeout: 50 * time.Millisecond, MinRemaining: 40 * time.Millisecond})
	_, a2 := ghSeeder(t, h2, g2, "seederA00001", "all", ghSilent)
	_, b2 := ghSeeder(t, h2, g2, "seederB00001", "all", ghSilent)
	res, err = g2.Challenge(context.Background(), ghReq(1), 80*time.Millisecond)
	if err != nil || res.OK || res.Code != "timeout" || a2.Load() != 1 || b2.Load() != 0 {
		t.Fatalf("res = %+v, err = %v, a=%d b=%d", res, err, a2.Load(), b2.Load())
	}
}

func TestGroupChallengeCoverageAndOffline(t *testing.T) {
	h, g := ghSetup(t, Options{}, GroupOptions{})
	_, a := ghSeeder(t, h, g, "seederA00001", "1-3", ghOK)
	_, b := ghSeeder(t, h, g, "seederB00001", "5,9", ghOK)
	ctx := context.Background()
	if res, err := g.Challenge(ctx, ghReq(5), time.Second); err != nil || !res.OK || a.Load() != 0 || b.Load() != 1 {
		t.Fatalf("item 5: %+v %v a=%d b=%d", res, err, a.Load(), b.Load())
	}
	if res, err := g.Challenge(ctx, ghReq(2), time.Second); err != nil || !res.OK || a.Load() != 1 {
		t.Fatalf("item 2: %+v %v", res, err)
	}
	if _, err := g.Challenge(ctx, ghReq(4), time.Second); !errors.Is(err, ErrSeedOffline) {
		t.Fatalf("uncovered item: %v", err)
	}
	other := GroupChallenge{GroupID: ghGroup, PostID: "NoSuchPost01", ItemID: "1", Item: 1}
	if _, err := g.Challenge(ctx, other, time.Second); !errors.Is(err, ErrSeedOffline) {
		t.Fatalf("unknown post: %v", err)
	}
}

func TestGroupChallengeBusy(t *testing.T) {
	h, g := ghSetup(t, Options{MaxPendingPerConn: 1}, GroupOptions{AttemptTimeout: 5 * time.Second})
	ghSeeder(t, h, g, "seederA00001", "all", ghSilent)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := g.Challenge(ctx, ghReq(1), 5*time.Second)
		done <- err
	}()
	ghEventually(t, "first challenge in flight", func() bool { return h.PendingCount() == 1 })
	res, err := g.Challenge(context.Background(), ghReq(1), time.Second)
	if err != nil || res.OK || res.Code != "busy" {
		t.Fatalf("saturated seeder: %+v %v", res, err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled challenge: %v", err)
	}
	ghEventually(t, "pending cleared", func() bool { return h.PendingCount() == 0 })
}

func TestGroupAvoidAndFeedback(t *testing.T) {
	clock := &ghClock{t: time.Unix(1_700_000_000, 0)}
	h, g := ghSetup(t, Options{}, GroupOptions{Now: clock.Now})
	_, a := ghSeeder(t, h, g, "seederA00001", "all", ghOK)
	_, b := ghSeeder(t, h, g, "seederB00001", "all", ghOK)
	ask := func(avoid ...string) string {
		t.Helper()
		res, err := g.Challenge(context.Background(), ghReq(1, avoid...), time.Second)
		if err != nil || !res.OK {
			t.Fatalf("challenge = %+v, %v", res, err)
		}
		return res.ProviderRef
	}
	refA := ask() // round-robin: A
	refB := ask() // B
	if refA == refB {
		t.Fatal("refs must be unique")
	}
	ask(refA) // round-robin points at A again, but A is avoided
	if a.Load() != 1 || b.Load() != 2 {
		t.Fatalf("avoid ignored: a=%d b=%d", a.Load(), b.Load())
	}

	if bad, alert := g.Feedback(ghGroup, "OtherPost001", refA, "reporter0001"); bad != "" || alert {
		t.Fatal("a ref of another post must be ignored")
	}
	if bad, _ := g.Feedback(ghGroup, ghPost, "unknown-ref", "reporter0001"); bad != "" {
		t.Fatal("unknown ref must be ignored")
	}
	// refFor returns a provider_ref for seeder A issued to requester who
	// (round-robin alternates A and B, so a few challenges suffice). A ref is
	// bound to its requester and single use (2.11), so every reporter needs
	// their own ref, obtained before A gets quarantined.
	refFor := func(who string) string {
		t.Helper()
		for range 4 {
			prev := a.Load()
			req := ghReq(1)
			req.RequesterMemberID = who
			res, err := g.Challenge(context.Background(), req, time.Second)
			if err != nil || !res.OK {
				t.Fatalf("challenge = %+v, %v", res, err)
			}
			if a.Load() != prev {
				return res.ProviderRef
			}
		}
		t.Fatal("seeder A never answered")
		return ""
	}
	who := []string{"reporter0001", "reporter0002", "reporter0002", "reporter0003", "reporter0004"}
	refs := make([]string, len(who))
	for i, w := range who {
		refs[i] = refFor(w)
	}
	self := refFor("seederA00001")
	spare := refFor("reporter0009") // never used: must expire

	// Feedback from anyone but the requester is ignored and does not burn the ref.
	if bad, alert := g.Feedback(ghGroup, ghPost, refs[0], "reporter0002"); bad != "" || alert {
		t.Fatal("a ref must only accept feedback from its requester")
	}
	if bad, alert := g.Feedback(ghGroup, ghPost, self, "seederA00001"); bad != "seederA00001" || alert {
		t.Fatalf("self report: %q %v", bad, alert)
	}
	if bad, _ := g.Feedback(ghGroup, ghPost, self, "seederA00001"); bad != "" {
		t.Fatal("a ref must be single use")
	}
	for i, w := range who {
		bad, alert := g.Feedback(ghGroup, ghPost, refs[i], w)
		if bad != "seederA00001" || alert != (i == 3) {
			t.Errorf("report %d by %s: %q alert=%v", i, w, bad, alert)
		}
	}
	if bad, _ := g.Feedback(ghGroup, ghPost, refs[0], "reporter0001"); bad != "" {
		t.Fatal("replayed feedback must be ignored")
	}
	before := a.Load()
	ask()
	ask()
	if a.Load() != before {
		t.Fatal("quarantined seeder was asked")
	}

	// Quarantine (1h), ref (5m) and report window (24h) all expire.
	clock.Add(25 * time.Hour)
	if bad, _ := g.Feedback(ghGroup, ghPost, spare, "reporter0009"); bad != "" {
		t.Fatal("expired ref must be ignored")
	}
	who2 := []string{"reporter0005", "reporter0006", "reporter0007"}
	refs2 := make([]string, len(who2))
	for i, w := range who2 {
		refs2[i] = refFor(w) // A answers again: the quarantine expired
	}
	for i, w := range who2 {
		if bad, alert := g.Feedback(ghGroup, ghPost, refs2[i], w); bad != "seederA00001" || alert != (i == 2) {
			t.Errorf("new window report %d: %q alert=%v", i, bad, alert)
		}
	}

	clock.Add(25 * time.Hour)
	g.Prune()
	g.mu.Lock()
	left := len(g.refs) + len(g.quarantine) + len(g.reports)
	g.mu.Unlock()
	if left != 0 {
		t.Fatalf("prune left %d entries", left)
	}
}

func TestGroupBroadcastNeverDisconnects(t *testing.T) {
	h, g := ghSetup(t, Options{SendQueue: 2}, GroupOptions{})
	mem := ghConn(t, h, g, ghGroup, "memberMid001", "member")
	owner := ghConn(t, h, g, ghGroup, "ownerMid0001", "owner")
	ev := func(n string) []byte { return mustJSON(map[string]string{"type": "group_event", "n": n}) }
	for _, n := range []string{"1", "2", "3"} { // "3" overflows both queues
		g.Broadcast(ghGroup, "", ev(n))
	}
	g.Broadcast(ghGroup, "owner", ev("4"))
	ghAlive(t, mem)
	ghAlive(t, owner)

	for _, n := range []string{"1", "2"} {
		if f := ghNext(t, mem); f["n"] != n {
			t.Fatalf("member frame = %v, want %s", f, n)
		}
	}
	g.Broadcast(ghGroup, "", ev("5"))
	if f := ghNext(t, mem); f["type"] != "group_resync" || f["group_id"] != ghGroup {
		t.Fatalf("expected group_resync first, got %v", f)
	}
	if f := ghNext(t, mem); f["n"] != "5" {
		t.Fatalf("frame = %v", f)
	}
	ghNoFrame(t, mem)

	for _, n := range []string{"1", "2"} {
		if f := ghNext(t, owner); f["n"] != n {
			t.Fatalf("owner frame = %v, want %s", f, n)
		}
	}
	g.FlushResync()
	if f := ghNext(t, owner); f["type"] != "group_resync" {
		t.Fatalf("expected flushed group_resync, got %v", f)
	}
	g.FlushResync()
	ghNoFrame(t, owner)

	g.Broadcast(ghGroup, "owner", ev("6"))
	if f := ghNext(t, owner); f["n"] != "6" {
		t.Fatalf("frame = %v", f)
	}
	ghNoFrame(t, mem)
}

func TestGroupCommands(t *testing.T) {
	h, g := ghSetup(t, Options{}, GroupOptions{})
	ctx := context.Background()
	if _, err := g.Command(ctx, ghGroup, "ownerMid0001", g.AuthGen(), "memberMid001", "0123456789abcdef", "enc", time.Second); !errors.Is(err, ErrTargetOffline) {
		t.Fatalf("offline target: %v", err)
	}
	target := ghConn(t, h, g, ghGroup, "memberMid001", "member")
	other := ghConn(t, h, g, ghGroup, "otherMid0001", "member")
	go func() {
		for {
			select {
			case <-target.Done():
				return
			case b := <-target.Send():
				var f map[string]string
				if json.Unmarshal(b, &f) != nil || f["type"] != "group_cmd" {
					continue
				}
				if g.DeliverCmd(other, f["req_id"], "forged") {
					t.Error("reply from another connection accepted")
				}
				if f["encrypted_cmd"] == "silent" {
					continue
				}
				g.DeliverCmd(target, f["req_id"], "reply:"+f["cmd_id"]+":"+f["group_id"])
			}
		}
	}()

	reply, err := g.Command(ctx, ghGroup, "ownerMid0001", g.AuthGen(), "memberMid001", "0123456789abcdef", "enc", time.Second)
	if err != nil || reply != "reply:0123456789abcdef:"+ghGroup {
		t.Fatalf("reply = %q, err = %v", reply, err)
	}
	if _, err := g.Command(ctx, ghGroup, "ownerMid0001", g.AuthGen(), "memberMid001", "1111111111111111", "silent", 50*time.Millisecond); !errors.Is(err, ErrTimeout) {
		t.Fatalf("silent target: %v", err)
	}
	if g.DeliverCmd(target, "unknown", "x") {
		t.Fatal("unknown req_id accepted")
	}

	errc := make(chan error, 1)
	go func() {
		_, err := g.Command(ctx, ghGroup, "ownerMid0001", g.AuthGen(), "memberMid001", "fedcba9876543210", "silent", 5*time.Second)
		errc <- err
	}()
	ghEventually(t, "command pending", func() bool {
		g.mu.Lock()
		defer g.mu.Unlock()
		return len(g.cmds) == 1
	})
	h.Detach(target)
	select {
	case err := <-errc:
		if !errors.Is(err, ErrProviderGone) {
			t.Fatalf("disconnect during command: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiting command was not failed on disconnect")
	}
}

// TestGroupCommandOwnerStale: a remote command whose owner authorization was
// revoked (transfer, kick, dissolve) after the caller's generation snapshot
// is refused under the Hub lock and never reaches the target (P0-06).
func TestGroupCommandOwnerStale(t *testing.T) {
	h, g := ghSetup(t, Options{}, GroupOptions{})
	ctx := context.Background()
	const owner = "ownerMid0001"
	target := ghConn(t, h, g, ghGroup, "memberMid001", "member")
	// drain discards queued frames and counts the group_cmd ones.
	drain := func() (cmds int) {
		for {
			select {
			case b := <-target.Send():
				var f map[string]string
				if json.Unmarshal(b, &f) == nil && f["type"] == "group_cmd" {
					cmds++
				}
			case <-time.After(50 * time.Millisecond):
				return cmds
			}
		}
	}

	// Revoking an unrelated member does not invalidate the owner's snapshot.
	gen := g.AuthGen()
	g.Revoke(ghGroup, "otherMid0001", "kicked")
	go func() {
		select {
		case b := <-target.Send():
			var f map[string]string
			if json.Unmarshal(b, &f) == nil && f["type"] == "group_cmd" {
				g.DeliverCmd(target, f["req_id"], "ok")
			}
		case <-time.After(2 * time.Second):
		}
	}()
	if reply, err := g.Command(ctx, ghGroup, owner, gen, "memberMid001", "0123456789abcdef", "enc", time.Second); err != nil || reply != "ok" {
		t.Fatalf("unrelated revocation: reply = %q, err = %v", reply, err)
	}

	// Commands racing a transfer either went out before it or are refused;
	// once SetRole has returned, every command on the old snapshot is refused.
	gen = g.AuthGen()
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() {
			_, err := g.Command(ctx, ghGroup, owner, gen, "memberMid001", "2222222222222222", "enc", 20*time.Millisecond)
			errs <- err
		}()
	}
	g.SetRole(ghGroup, owner, "member")
	for i := 0; i < 8; i++ {
		if err := <-errs; err != nil && !errors.Is(err, ErrOwnerStale) && !errors.Is(err, ErrTimeout) && !errors.Is(err, ErrProviderBusy) {
			t.Fatalf("racing command: %v", err)
		}
	}
	if _, err := g.Command(ctx, ghGroup, owner, gen, "memberMid001", "3333333333333333", "enc", time.Second); !errors.Is(err, ErrOwnerStale) {
		t.Fatalf("after transfer: err = %v, want ErrOwnerStale", err)
	}
	drain()

	stale := func(name string, revoke func()) {
		t.Helper()
		gen := g.AuthGen()
		revoke()
		if _, err := g.Command(ctx, ghGroup, owner, gen, "memberMid001", "4444444444444444", "enc", time.Second); !errors.Is(err, ErrOwnerStale) {
			t.Fatalf("%s: err = %v, want ErrOwnerStale", name, err)
		}
		if n := drain(); n != 0 {
			t.Fatalf("%s: %d group_cmd frame(s) reached the target", name, n)
		}
		g.mu.Lock()
		pending := len(g.cmds)
		g.mu.Unlock()
		if pending != 0 {
			t.Fatalf("%s: %d command(s) left waiting", name, pending)
		}
	}
	stale("owner transfer", func() {
		g.SetRole(ghGroup, owner, "member")
		g.SetRole(ghGroup, "memberMid001", "owner")
	})
	stale("owner kicked", func() { g.Revoke(ghGroup, owner, "kicked") })
	stale("group dissolved", func() { g.Revoke(ghGroup, "", "dissolved") })
}

// TestGroupCommandRevokeRace: Command checks the owner generation, picks the
// target, registers the wait and enqueues group_cmd inside ONE g.mu critical
// section, so once SetRole / Revoke has returned no command issued on the old
// owner snapshot can still land in the target's send queue (P0-06,
// re-review ①). Before the fix the enqueue ran after g.mu was released, and a
// command that had passed the check could be queued after the revocation.
func TestGroupCommandRevokeRace(t *testing.T) {
	h, g := ghSetup(t, Options{}, GroupOptions{})
	ctx := context.Background()
	const owner = "ownerMid0001"
	target := ghConn(t, h, g, ghGroup, "memberMid001", "member")
	// drain empties the send queue without waiting and counts group_cmd frames.
	drain := func() (cmds int) {
		for {
			select {
			case b := <-target.Send():
				var f map[string]string
				if json.Unmarshal(b, &f) == nil && f["type"] == "group_cmd" {
					cmds++
				}
			default:
				return cmds
			}
		}
	}
	revokes := []struct {
		name string
		fn   func()
	}{
		{"owner transfer", func() { g.SetRole(ghGroup, owner, "member") }},
		{"owner kicked", func() { g.Revoke(ghGroup, owner, "kicked") }},
	}

	for round := 0; round < 60; round++ {
		rv := revokes[round%len(revokes)]
		gen := g.AuthGen()
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for n := 0; n < 100000; n++ {
					_, err := g.Command(ctx, ghGroup, owner, gen, "memberMid001", "5555555555555555", "enc", time.Millisecond)
					switch {
					case errors.Is(err, ErrOwnerStale):
						return
					case errors.Is(err, ErrTimeout), errors.Is(err, ErrProviderBusy):
						// issued before the revocation (or queue full): keep racing
					default:
						t.Errorf("racing command: %v", err)
						return
					}
				}
				t.Error("command never observed the revocation")
			}()
		}
		time.Sleep(time.Millisecond) // let the commands get going
		rv.fn()
		// Everything queued before the revocation is already in the channel:
		// the enqueue happens under g.mu, which the revocation then took.
		drain()
		wg.Wait()
		if n := drain(); n != 0 {
			t.Fatalf("round %d (%s): %d group_cmd frame(s) queued after the revocation returned", round, rv.name, n)
		}
		g.mu.Lock()
		pending := len(g.cmds)
		g.mu.Unlock()
		if pending != 0 {
			t.Fatalf("round %d (%s): %d command(s) left waiting", round, rv.name, pending)
		}
	}
}
