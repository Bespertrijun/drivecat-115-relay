package hub

// Group routing (GROUPS_PROTOCOL.md §9.6, §10): authenticated group
// memberships per connection, per-post seeding routes with item coverage,
// group challenges with fallback, provider refs + quarantine + misbehaviour
// reports, non-blocking event broadcast and remote commands.
//
// GroupHub wraps a Hub and shares its connections and pending-challenge
// table (so Hub.Detach fails in-flight group challenges as usual). Its own
// state is dropped by a watcher started on a connection's first Auth.
// Lock order: GroupHub.mu, then Hub.mu — never the reverse.

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"
)

// Group errors.
var (
	ErrSeedOffline   = errors.New("no seeder online for post")          // → 503 seed_offline
	ErrTargetOffline = errors.New("command target not online")          // → 503 target_offline
	ErrTooManyGroups = errors.New("too many groups on this connection") // → group_auth_ack too_many_groups
)

// Item id / range code limits (GROUPS_PROTOCOL.md §5.4, §7).
const (
	MaxItemID        = 1<<31 - 1
	MaxRangeSegments = 5000
)

// Failure codes of a group challenge, most diagnostic first (§9.6 step 6).
// "timeout" covers per-attempt timeouts and provider disconnects.
var failRank = map[string]int{
	"clock_skew": 6, "limit_exceeded": 5, "busy": 4, "timeout": 3, "error": 2, "not_found": 1,
}

// ParseItemID parses a canonical decimal item id 1..MaxItemID.
func ParseItemID(s string) (int64, bool) {
	if len(s) < 1 || len(s) > 10 || s[0] < '1' || s[0] > '9' {
		return 0, false
	}
	var n int64
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int64(c-'0')
	}
	return n, n <= MaxItemID
}

// ItemSet is the item coverage declared by group_register.
type ItemSet struct {
	All  bool
	segs [][2]int64 // ascending, non-adjacent closed ranges
}

// ParseItemSet decodes "all" or a canonical range code; anything
// non-canonical is rejected (§7).
func ParseItemSet(text string) (ItemSet, bool) {
	if text == "all" {
		return ItemSet{All: true}, true
	}
	if text == "" || strings.Count(text, ",") >= MaxRangeSegments {
		return ItemSet{}, false
	}
	parts := strings.Split(text, ",")
	segs := make([][2]int64, 0, len(parts))
	var last int64
	for _, part := range parts {
		aTxt, bTxt, dash := strings.Cut(part, "-")
		a, ok := ParseItemID(aTxt)
		if !ok {
			return ItemSet{}, false
		}
		b := a
		if dash {
			if b, ok = ParseItemID(bTxt); !ok || a >= b {
				return ItemSet{}, false
			}
		}
		if len(segs) > 0 && a <= last+1 {
			return ItemSet{}, false
		}
		segs = append(segs, [2]int64{a, b})
		last = b
	}
	return ItemSet{segs: segs}, true
}

// Has reports whether id is covered.
func (s ItemSet) Has(id int64) bool {
	if s.All {
		return true
	}
	i := sort.Search(len(s.segs), func(i int) bool { return s.segs[i][1] >= id })
	return i < len(s.segs) && s.segs[i][0] <= id
}

// GroupOptions configures a GroupHub. Zero values select the defaults.
type GroupOptions struct {
	MaxGroupsPerConn int              // 50
	MaxPostsPerConn  int              // 2000
	Now              func() time.Time // wall clock for ref / quarantine / report expiry
	AttemptTimeout   time.Duration    // per-seeder wait (12s)
	MinRemaining     time.Duration    // budget needed to try another seeder (3s)
	MaxAttempts      int              // seeders tried per challenge (6)
	QuarantineFor    time.Duration    // after challenge-feedback (1h)
	RefTTL           time.Duration    // provider_ref lifetime (5m)
	ReportWindow     time.Duration    // distinct reporters window (24h)
	ReportThreshold  int              // reporters that trigger provider_misbehaving (3)
	MaxRefs          int              // live provider_refs kept (50000)
	MaxQuarantine    int              // live quarantine entries kept (20000)
	MaxReportTargets int              // (gid, member) report windows kept (20000)
	MaxReporters     int              // distinct reporters kept per target (64)
	MarkTTL          time.Duration    // revocation / revision marks kept (15m)
}

type postKey struct{ gid, pid string }

type connGroup struct{ memberID, role string }

type claim struct {
	revision int64
	items    ItemSet
}

type connGroups struct {
	groups map[string]*connGroup
	posts  map[postKey]*claim
	resync map[string]bool // gid → a broadcast was dropped, group_resync owed
	// Per-connection indexes so dropConn never scans the global maps (2.11).
	refs map[string]struct{}
	quar map[quarKey]struct{}
}

type groupRoute struct {
	conns []*Conn
	next  int
}

// providerRef is a single-use handle on the seeder that answered a
// challenge. It is bound to the member who asked (requester): only they may
// send challenge-feedback for it, once (2.11).
type providerRef struct {
	conn           *Conn
	member         string // the seeder's member id
	requester      string // the member who issued the challenge
	gid, pid       string
	expire         time.Time
}

// revokeMark records the generation at which a membership (gid, mid) — or a
// whole group (gid, "") — was revoked, kept for MarkTTL. An Auth whose
// database check started at an older generation is refused (P0-06).
type revokeMark struct {
	seq uint64
	at  time.Time
}

// postRev is the newest revision the Hub has been told was committed for a
// post (rev < 0: deleted), kept for MarkTTL, so a registration or route that
// read an older revision cannot be (re)attached (2.8).
type postRev struct {
	rev int64
	at  time.Time
}

type quarKey struct {
	conn     *Conn
	gid, pid string
}

type cmdWait struct {
	conn *Conn
	ch   chan cmdOutcome // buffered(1); written once, under GroupHub.mu
}

type cmdOutcome struct {
	reply string
	err   error
}

// GroupHub is safe for concurrent use.
type GroupHub struct {
	h *Hub
	o GroupOptions

	mu         sync.Mutex
	conns      map[*Conn]*connGroups
	members    map[string]map[*Conn]struct{} // gid → authenticated conns
	routes     map[postKey]*groupRoute
	quarantine map[quarKey]time.Time
	refs       map[string]*providerRef
	reports    map[[2]string]map[string]time.Time // (gid, bad member) → reporter → when
	cmds       map[string]*cmdWait

	// gen is a monotonic generation counter. AuthGen snapshots it before the
	// database check of a group_auth; Revoke / SetRole / dissolve record the
	// generation of each revocation in revoked ((gid, mid), or (gid, "") for
	// the whole group), and Auth refuses a snapshot older than the newest
	// matching mark (P0-06).
	gen     uint64
	revoked map[[2]string]revokeMark
	// postRevs is the newest committed revision per post (2.8).
	postRevs map[postKey]postRev
}

// NewGroupHub creates the group layer on top of h.
func NewGroupHub(h *Hub, o GroupOptions) *GroupHub {
	defInt := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	defDur := func(v *time.Duration, d time.Duration) {
		if *v <= 0 {
			*v = d
		}
	}
	defInt(&o.MaxGroupsPerConn, 50)
	defInt(&o.MaxPostsPerConn, 2000)
	defInt(&o.MaxAttempts, 6)
	defInt(&o.ReportThreshold, 3)
	defInt(&o.MaxRefs, 50000)
	defInt(&o.MaxQuarantine, 20000)
	defInt(&o.MaxReportTargets, 20000)
	defInt(&o.MaxReporters, 64)
	defDur(&o.AttemptTimeout, 12*time.Second)
	defDur(&o.MinRemaining, 3*time.Second)
	defDur(&o.QuarantineFor, time.Hour)
	defDur(&o.RefTTL, 5*time.Minute)
	defDur(&o.ReportWindow, 24*time.Hour)
	defDur(&o.MarkTTL, 15*time.Minute)
	if o.Now == nil {
		o.Now = time.Now
	}
	return &GroupHub{
		h: h, o: o,
		conns:      make(map[*Conn]*connGroups),
		members:    make(map[string]map[*Conn]struct{}),
		routes:     make(map[postKey]*groupRoute),
		quarantine: make(map[quarKey]time.Time),
		refs:       make(map[string]*providerRef),
		reports:    make(map[[2]string]map[string]time.Time),
		cmds:       make(map[string]*cmdWait),
		revoked:    make(map[[2]string]revokeMark),
		postRevs:   make(map[postKey]postRev),
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

// ---- membership ----

// ErrAuthStale: the membership (or the whole group) was revoked after the
// caller's database check started; the group_auth must be answered with the
// member's current status instead (P0-06).
var ErrAuthStale = errors.New("membership revoked during authentication")

// AuthGen returns the current revocation generation. Take it BEFORE the
// database check of a group_auth and pass it to AuthAt (P0-06).
func (g *GroupHub) AuthGen() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.gen
}

// markRevokedLocked records a revocation of (gid, mid) — the whole group
// when mid is "" — at a fresh generation.
func (g *GroupHub) markRevokedLocked(gid, mid string) {
	g.gen++
	g.revoked[[2]string{gid, mid}] = revokeMark{seq: g.gen, at: g.o.Now()}
}

// revokedSinceLocked reports whether (gid, mid) or the whole gid was
// revoked after generation gen.
func (g *GroupHub) revokedSinceLocked(gid, mid string, gen uint64) bool {
	for _, k := range [2][2]string{{gid, ""}, {gid, mid}} {
		if m, ok := g.revoked[k]; ok && m.seq > gen {
			return true
		}
	}
	return false
}

// Auth records that c is authenticated for gid as memberID with role,
// without a revocation snapshot (callers that need race safety use AuthAt).
func (g *GroupHub) Auth(c *Conn, gid, memberID, role string) error {
	return g.AuthAt(c, gid, memberID, role, ^uint64(0))
}

// AuthAt records that c is authenticated for gid as memberID with role. It
// is idempotent; re-authenticating as another member drops old claims. It
// fails with ErrAuthStale when the member or group was revoked after gen
// (the AuthGen snapshot taken before the database check), so a kick, leave,
// transfer or dissolve committed in between cannot be undone by a stale
// group_auth (P0-06).
func (g *GroupHub) AuthAt(c *Conn, gid, memberID, role string, gen uint64) error {
	select {
	case <-c.Done():
		return ErrProviderGone
	default:
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.revokedSinceLocked(gid, memberID, gen) {
		return ErrAuthStale
	}
	cg := g.conns[c]
	if cg == nil {
		cg = &connGroups{groups: map[string]*connGroup{}, posts: map[postKey]*claim{}, resync: map[string]bool{},
			refs: map[string]struct{}{}, quar: map[quarKey]struct{}{}}
		g.conns[c] = cg
		go func() { <-c.Done(); g.dropConn(c) }()
	}
	if m := cg.groups[gid]; m != nil {
		if m.memberID != memberID {
			g.dropGroupPostsLocked(c, cg, gid)
		}
		m.memberID, m.role = memberID, role
		return nil
	}
	if len(cg.groups) >= g.o.MaxGroupsPerConn {
		return ErrTooManyGroups
	}
	cg.groups[gid] = &connGroup{memberID: memberID, role: role}
	set := g.members[gid]
	if set == nil {
		set = make(map[*Conn]struct{})
		g.members[gid] = set
	}
	set[c] = struct{}{}
	return nil
}

// Membership returns c's member id and role in gid.
func (g *GroupHub) Membership(c *Conn, gid string) (memberID, role string, ok bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if cg := g.conns[c]; cg != nil {
		if m := cg.groups[gid]; m != nil {
			return m.memberID, m.role, true
		}
	}
	return "", "", false
}

// Register claims (gid, pid) at revision with the given coverage, replacing
// an earlier claim by c. It returns "" or a §10.2 reject reason. The claim
// is checked against the newest revision the Hub was told committed
// (BumpPost / DropPosts) under the same lock that attaches the route, so a
// registration that read the post before an update or delete committed is
// refused with stale_revision / not_found instead of re-attaching (2.8).
func (g *GroupHub) Register(c *Conn, gid, pid string, revision int64, items ItemSet) string {
	now := g.o.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	cg := g.conns[c]
	if cg == nil || cg.groups[gid] == nil {
		return "not_authed"
	}
	key := postKey{gid, pid}
	if cur, ok := g.postRevs[key]; ok {
		switch {
		case cur.rev < 0:
			return "not_found"
		case revision < cur.rev:
			return "stale_revision"
		case revision > cur.rev:
			g.postRevs[key] = postRev{rev: revision, at: now}
		}
	} else {
		g.postRevs[key] = postRev{rev: revision, at: now}
	}
	if cl := cg.posts[key]; cl != nil {
		cl.revision, cl.items = revision, items
		return ""
	}
	if len(cg.posts) >= g.o.MaxPostsPerConn {
		return "too_many_posts"
	}
	cg.posts[key] = &claim{revision: revision, items: items}
	r := g.routes[key]
	if r == nil {
		r = &groupRoute{}
		g.routes[key] = r
	}
	r.conns = append(r.conns, c)
	return ""
}

// Unregister releases c's claims on pids in gid; with all it releases every
// claim in gid and drops the authentication too.
func (g *GroupHub) Unregister(c *Conn, gid string, pids []string, all bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	cg := g.conns[c]
	if cg == nil || cg.groups[gid] == nil {
		return
	}
	if all {
		g.removeGroupLocked(c, cg, gid)
		return
	}
	for _, pid := range pids {
		g.dropClaimLocked(c, cg, postKey{gid, pid})
	}
}

func (g *GroupHub) dropClaimLocked(c *Conn, cg *connGroups, key postKey) {
	if _, ok := cg.posts[key]; !ok {
		return
	}
	delete(cg.posts, key)
	if r := g.routes[key]; r != nil {
		for i, rc := range r.conns {
			if rc == c {
				r.conns = append(r.conns[:i], r.conns[i+1:]...)
				break
			}
		}
		if len(r.conns) == 0 {
			delete(g.routes, key)
		} else {
			r.next %= len(r.conns)
		}
	}
}

func (g *GroupHub) dropGroupPostsLocked(c *Conn, cg *connGroups, gid string) {
	for key := range cg.posts {
		if key.gid == gid {
			g.dropClaimLocked(c, cg, key)
		}
	}
}

func (g *GroupHub) removeGroupLocked(c *Conn, cg *connGroups, gid string) {
	g.dropGroupPostsLocked(c, cg, gid)
	delete(cg.groups, gid)
	delete(cg.resync, gid)
	if set := g.members[gid]; set != nil {
		delete(set, c)
		if len(set) == 0 {
			delete(g.members, gid)
		}
	}
}

// dropConn forgets everything about a detached connection.
func (g *GroupHub) dropConn(c *Conn) {
	g.mu.Lock()
	defer g.mu.Unlock()
	cg := g.conns[c]
	if cg == nil {
		return
	}
	for gid := range cg.groups {
		g.removeGroupLocked(c, cg, gid)
	}
	// Per-connection indexes: no scan of the global maps under the lock (2.11).
	for ref := range cg.refs {
		delete(g.refs, ref)
	}
	for k := range cg.quar {
		delete(g.quarantine, k)
	}
	delete(g.conns, c)
	for id, w := range g.cmds {
		if w.conn == c {
			delete(g.cmds, id)
			w.ch <- cmdOutcome{err: ErrProviderGone}
		}
	}
}

// Revoke sends group_revoked to mid's connections in gid (every member
// when mid is "") and drops their authentication and claims.
//
// The revocation is recorded at a fresh generation first, so a group_auth
// whose database check started before this point (and so may have read the
// old status) is refused by AuthAt instead of re-attaching (P0-06).
func (g *GroupHub) Revoke(gid, mid, reason string) {
	frame := mustJSON(map[string]string{"type": "group_revoked", "group_id": gid, "reason": reason})
	g.mu.Lock()
	defer g.mu.Unlock()
	g.markRevokedLocked(gid, mid)
	for c := range g.members[gid] {
		cg := g.conns[c]
		if mid != "" && cg.groups[gid].memberID != mid {
			continue
		}
		g.h.Enqueue(c, frame) // best effort: a full queue just misses the notice
		g.removeGroupLocked(c, cg, gid)
	}
}

// SetRole updates mid's role on its live connections (owner transfer). The
// role change is recorded as a revocation of (gid, mid), so a group_auth
// whose database check read the old role before the transfer committed is
// refused by AuthAt instead of attaching with a stale role (P0-06).
func (g *GroupHub) SetRole(gid, mid, role string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.markRevokedLocked(gid, mid)
	for c := range g.members[gid] {
		if m := g.conns[c].groups[gid]; m.memberID == mid {
			m.role = role
		}
	}
}

// DropPosts removes every seeding route and issued provider_ref of the given
// posts after they were deleted or evicted, and marks them deleted (kept for
// MarkTTL) so a group_register that read the post before the delete committed
// cannot re-attach it (2.8) and stale feedback cannot quarantine seeders.
// For a revision upgrade use BumpPost instead.
func (g *GroupHub) DropPosts(gid string, pids ...string) {
	if len(pids) == 0 {
		return
	}
	now := g.o.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	dropped := make(map[string]struct{}, len(pids))
	for _, pid := range pids {
		key := postKey{gid, pid}
		g.postRevs[key] = postRev{rev: -1, at: now}
		g.dropRouteLocked(key, 0)
		dropped[pid] = struct{}{}
	}
	for ref, pr := range g.refs {
		if pr.gid == gid {
			if _, ok := dropped[pr.pid]; ok {
				g.deleteRefLocked(ref, pr)
			}
		}
	}
}

// BumpPost records that revision rev of (gid, pid) committed and drops every
// route registered for an older revision; seeders already registered at rev
// or newer keep their route. A stale group_register (or an in-flight route
// pick) for an older revision is refused afterwards (2.8).
func (g *GroupHub) BumpPost(gid, pid string, rev int64) {
	now := g.o.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	key := postKey{gid, pid}
	cur, ok := g.postRevs[key]
	if ok && cur.rev < 0 {
		return // already deleted: a late update notice must not revive it
	}
	if !ok || rev > cur.rev {
		g.postRevs[key] = postRev{rev: rev, at: now}
	} else {
		rev = cur.rev
	}
	g.dropRouteLocked(key, rev)
}

// dropRouteLocked removes the claims on key whose revision is below minRev
// (minRev <= 0: every claim) and the route itself once it is empty.
func (g *GroupHub) dropRouteLocked(key postKey, minRev int64) {
	r := g.routes[key]
	if r == nil {
		return
	}
	kept := r.conns[:0]
	for _, c := range r.conns {
		cg := g.conns[c]
		if cl := cg.posts[key]; minRev > 0 && cl != nil && cl.revision >= minRev {
			kept = append(kept, c)
			continue
		}
		delete(cg.posts, key)
	}
	if len(kept) == 0 {
		delete(g.routes, key)
		return
	}
	r.conns = kept
	r.next %= len(kept)
}

// Seeders returns the number of distinct members seeding (gid, pid).
func (g *GroupHub) Seeders(gid, pid string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	r := g.routes[postKey{gid, pid}]
	if r == nil {
		return 0
	}
	seen := make(map[string]struct{}, len(r.conns))
	for _, c := range r.conns {
		seen[g.conns[c].groups[gid].memberID] = struct{}{}
	}
	return len(seen)
}

// SeedersByPost returns post_id → distinct seeding members (non-zero only).
func (g *GroupHub) SeedersByPost(gid string) map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	sets := map[string]map[string]struct{}{}
	for c := range g.members[gid] {
		cg := g.conns[c]
		mid := cg.groups[gid].memberID
		for key := range cg.posts {
			if key.gid != gid {
				continue
			}
			if sets[key.pid] == nil {
				sets[key.pid] = map[string]struct{}{}
			}
			sets[key.pid][mid] = struct{}{}
		}
	}
	out := make(map[string]int, len(sets))
	for pid, set := range sets {
		out[pid] = len(set)
	}
	return out
}

// OnlineMembers returns the members of gid with an authenticated connection.
func (g *GroupHub) OnlineMembers(gid string) map[string]bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := map[string]bool{}
	for c := range g.members[gid] {
		out[g.conns[c].groups[gid].memberID] = true
	}
	return out
}

// ---- broadcast ----

// Broadcast queues frame on every connection authenticated for gid (only
// those with role when role != "") without ever blocking or disconnecting:
// a full queue drops the frame and owes the connection a group_resync.
func (g *GroupHub) Broadcast(gid, role string, frame []byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for c := range g.members[gid] {
		cg := g.conns[c]
		if role != "" && cg.groups[gid].role != role {
			continue
		}
		if cg.resync[gid] && !g.sendResyncLocked(c, cg, gid) {
			continue
		}
		if !g.h.Enqueue(c, frame) {
			cg.resync[gid] = true
		}
	}
}

func (g *GroupHub) sendResyncLocked(c *Conn, cg *connGroups, gid string) bool {
	if !g.h.Enqueue(c, mustJSON(map[string]string{"type": "group_resync", "group_id": gid})) {
		return false
	}
	delete(cg.resync, gid)
	return true
}

// FlushResync retries owed group_resync frames (called periodically).
func (g *GroupHub) FlushResync() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for c, cg := range g.conns {
		for gid := range cg.resync {
			g.sendResyncLocked(c, cg, gid)
		}
	}
}

// ---- challenges ----

// GroupChallenge is a validated POST …/posts/{pid}/challenge request.
type GroupChallenge struct {
	GroupID, PostID, ItemID string
	Item                    int64 // ItemID parsed by ParseItemID
	Start, End, TS          int64
	MAC                     string
	Avoid                   []string // provider_refs to skip
	// RequesterMemberID is the member who issued the challenge. The
	// provider_ref handed out is bound to it: only that member may send
	// challenge-feedback for the ref, once (2.11).
	RequesterMemberID string
}

// GroupChallengeResult is the outcome: OK with a fresh ProviderRef, a
// terminal bad_request / rejected, or the most diagnostic failure Code.
type GroupChallengeResult struct {
	Result
	ProviderRef string
}

type groupChallengeFrame struct {
	Type    string `json:"type"`
	ReqID   string `json:"req_id"`
	GroupID string `json:"group_id"`
	PostID  string `json:"post_id"`
	ItemID  string `json:"item_id"`
	Start   int64  `json:"start"`
	End     int64  `json:"end"`
	TS      int64  `json:"ts"`
	MAC     string `json:"mac"`
}

// Challenge asks seeders of the post in turn within the total budget
// (GROUPS_PROTOCOL.md §9.6). It fails with ErrSeedOffline when no seeder
// could be tried at all, or with ctx's error when the caller went away.
func (g *GroupHub) Challenge(ctx context.Context, req GroupChallenge, total time.Duration) (GroupChallengeResult, error) {
	deadline := time.Now().Add(total)
	avoid := g.resolveAvoid(req)
	tried := map[*Conn]bool{}
	best := GroupChallengeResult{}
	worse := func(code, msg string) {
		if failRank[code] > failRank[best.Code] {
			best.Code, best.Message = code, msg
		}
	}
	for attempt := 0; attempt < g.o.MaxAttempts; attempt++ {
		remaining := time.Until(deadline)
		if attempt > 0 && remaining < g.o.MinRemaining {
			break
		}
		c, member, reqID, p, claimRev, busy := g.pick(req, tried, avoid)
		if c == nil {
			if busy {
				worse("busy", "")
			} else if attempt == 0 {
				return GroupChallengeResult{}, ErrSeedOffline
			}
			break
		}
		tried[c] = true
		res, err := g.ask(ctx, c, reqID, p, req, min(remaining, g.o.AttemptTimeout))
		switch {
		case ctx.Err() != nil:
			return GroupChallengeResult{}, ctx.Err()
		case errors.Is(err, ErrProviderBusy):
			worse("busy", "")
		case err != nil:
			worse("timeout", "")
		case res.Malformed:
			worse("error", "malformed provider response")
		case res.OK:
			// The ref is bound to the requester (2.11). If the post was updated or
			// deleted while the challenge was in flight, the answer belongs to a
			// superseded revision: discard it and try the next seeder (2.8).
			ref, fresh := g.newRef(c, member, req.RequesterMemberID, req.GroupID, req.PostID, claimRev)
			if !fresh {
				worse("error", "seeder revision superseded")
				continue
			}
			return GroupChallengeResult{Result: res, ProviderRef: ref}, nil
		case res.Code == "bad_request" || res.Code == "rejected":
			return GroupChallengeResult{Result: res}, nil
		case failRank[res.Code] > 0:
			worse(res.Code, res.Message)
		default:
			worse("error", res.Message)
		}
	}
	if best.Code == "" {
		best.Code = "timeout"
	}
	return best, nil
}

// pick chooses the next eligible seeder round-robin and registers the
// pending request under both locks. claimRev is the revision the chosen
// seeder registered (checked again by newRef when the answer arrives, 2.8).
// busy reports that eligible seeders exist but all are saturated.
func (g *GroupHub) pick(req GroupChallenge, tried, avoid map[*Conn]bool) (c *Conn, member, reqID string, p *pendingReq,
	claimRev int64, busy bool) {
	key := postKey{req.GroupID, req.PostID}
	now := g.o.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	r := g.routes[key]
	if r == nil {
		return nil, "", "", nil, 0, false
	}
	n := len(r.conns)
	for i := range n {
		idx := (r.next + i) % n
		cand := r.conns[idx]
		if tried[cand] || avoid[cand] {
			continue
		}
		if until, ok := g.quarantine[quarKey{cand, req.GroupID, req.PostID}]; ok && now.Before(until) {
			continue
		}
		cg := g.conns[cand]
		cl := cg.posts[key]
		if cl == nil || !cl.items.Has(req.Item) {
			continue
		}
		// Never route to a claim older than the newest committed revision, or
		// to a post marked deleted (2.8).
		if cur, ok := g.postRevs[key]; ok && (cur.rev < 0 || cl.revision < cur.rev) {
			continue
		}
		g.h.mu.Lock()
		if cand.detached {
			g.h.mu.Unlock()
			continue
		}
		if len(cand.pending) >= g.h.maxPending {
			g.h.mu.Unlock()
			busy = true
			continue
		}
		reqID = newReqID()
		p = &pendingReq{conn: cand, ch: make(chan pendingOutcome, 1)}
		g.h.pending[reqID] = p
		cand.pending[reqID] = struct{}{}
		g.h.mu.Unlock()
		r.next = (idx + 1) % n
		return cand, cg.groups[req.GroupID].memberID, reqID, p, cl.revision, false
	}
	return nil, "", "", nil, 0, busy
}

// ask sends the registered challenge to c and waits up to timeout.
func (g *GroupHub) ask(ctx context.Context, c *Conn, reqID string, p *pendingReq, req GroupChallenge, timeout time.Duration) (Result, error) {
	frame := mustJSON(groupChallengeFrame{Type: "group_challenge", ReqID: reqID, GroupID: req.GroupID,
		PostID: req.PostID, ItemID: req.ItemID, Start: req.Start, End: req.End, TS: req.TS, MAC: req.MAC})
	h := g.h
	if !h.Enqueue(c, frame) {
		if h.cancelPending(reqID) {
			return Result{}, ErrProviderBusy
		}
		return h.outcome(p)
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case out := <-p.ch:
		return out.res, out.err
	case <-timer.C:
		if h.cancelPending(reqID) {
			return Result{}, ErrTimeout
		}
		return h.outcome(p)
	case <-ctx.Done():
		if h.cancelPending(reqID) {
			return Result{}, ctx.Err()
		}
		return h.outcome(p)
	}
}

func (g *GroupHub) resolveAvoid(req GroupChallenge) map[*Conn]bool {
	out := map[*Conn]bool{}
	if len(req.Avoid) == 0 {
		return out
	}
	now := g.o.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, ref := range req.Avoid {
		if pr := g.refs[ref]; pr != nil && now.Before(pr.expire) && pr.gid == req.GroupID && pr.pid == req.PostID {
			out[pr.conn] = true
		}
	}
	return out
}

// evictScan bounds how many map entries one capacity eviction inspects, so
// the GroupHub lock is never held for a full scan of a large map (2.11).
const evictScan = 256

// newRef issues a single-use provider_ref for seeder c (member) that
// answered requester's challenge on revision rev of (gid, pid). It returns
// ok = false — and no ref — when the post was deleted or a newer revision
// committed while the challenge was in flight, so an answer computed from a
// stale revision is never handed out (2.8), or when c is gone.
func (g *GroupHub) newRef(c *Conn, member, requester, gid, pid string, rev int64) (string, bool) {
	var b [16]byte
	_, _ = rand.Read(b[:])
	ref := base64.RawURLEncoding.EncodeToString(b[:])
	now := g.o.Now()
	key := postKey{gid, pid}
	g.mu.Lock()
	defer g.mu.Unlock()
	cg := g.conns[c]
	if cg == nil {
		return "", false
	}
	if cur, ok := g.postRevs[key]; ok && (cur.rev < 0 || rev < cur.rev) {
		return "", false
	}
	if len(g.refs) >= g.o.MaxRefs {
		g.evictRefsLocked(now)
	}
	g.refs[ref] = &providerRef{conn: c, member: member, requester: requester, gid: gid, pid: pid,
		expire: now.Add(g.o.RefTTL)}
	cg.refs[ref] = struct{}{}
	return ref, true
}

func (g *GroupHub) deleteRefLocked(ref string, pr *providerRef) {
	delete(g.refs, ref)
	if cg := g.conns[pr.conn]; cg != nil {
		delete(cg.refs, ref)
	}
}

// evictRefsLocked frees room in refs: expired entries among at most
// evictScan inspected ones, or else one live entry (oldest-first is not
// needed: a dropped ref only means its feedback is ignored).
func (g *GroupHub) evictRefsLocked(now time.Time) {
	scanned, freed, victim := 0, 0, ""
	for ref, pr := range g.refs {
		if !now.Before(pr.expire) {
			g.deleteRefLocked(ref, pr)
			freed++
		} else if victim == "" {
			victim = ref
		}
		if scanned++; scanned >= evictScan {
			break
		}
	}
	if freed == 0 && victim != "" {
		g.deleteRefLocked(victim, g.refs[victim])
	}
}

func (g *GroupHub) deleteQuarLocked(k quarKey) {
	delete(g.quarantine, k)
	if cg := g.conns[k.conn]; cg != nil {
		delete(cg.quar, k)
	}
}

// evictQuarLocked frees room in quarantine the same bounded way.
func (g *GroupHub) evictQuarLocked(now time.Time) {
	scanned, freed := 0, 0
	var victim *quarKey
	for k, until := range g.quarantine {
		if !now.Before(until) {
			g.deleteQuarLocked(k)
			freed++
		} else if victim == nil {
			v := k
			victim = &v
		}
		if scanned++; scanned >= evictScan {
			break
		}
	}
	if freed == 0 && victim != nil {
		g.deleteQuarLocked(*victim)
	}
}

// evictReportsLocked frees room in reports: targets whose reporters all
// expired among at most evictScan inspected ones, or else one target.
func (g *GroupHub) evictReportsLocked(now time.Time) {
	scanned, freed := 0, 0
	var victim *[2]string
	for key, set := range g.reports {
		live := false
		for _, at := range set {
			if now.Sub(at) < g.o.ReportWindow {
				live = true
				break
			}
		}
		if !live {
			delete(g.reports, key)
			freed++
		} else if victim == nil {
			v := key
			victim = &v
		}
		if scanned++; scanned >= evictScan {
			break
		}
	}
	if freed == 0 && victim != nil {
		delete(g.reports, *victim)
	}
}

// Feedback handles challenge-feedback: the ref's connection is quarantined
// for the post, and reporter is counted against the provider's member. It
// returns that member ("" for an unknown / expired / foreign ref) and
// alert = true exactly when the ReportThreshold-th distinct reporter
// within ReportWindow arrives. Self-reports quarantine but never count.
//
// A ref is bound to the member who issued the challenge (2.11): feedback
// from anyone else is ignored and does NOT consume the ref (so it cannot be
// burnt by a third party). Valid feedback consumes the ref: a replay is a
// no-op. Quarantine, report targets and reporters per target are capped.
func (g *GroupHub) Feedback(gid, pid, ref, reporter string) (badMember string, alert bool) {
	now := g.o.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	pr := g.refs[ref]
	if pr == nil || !now.Before(pr.expire) || pr.gid != gid || pr.pid != pid {
		return "", false
	}
	if cur, ok := g.postRevs[postKey{gid, pid}]; ok && cur.rev < 0 {
		g.deleteRefLocked(ref, pr)
		return "", false
	}
	if pr.requester != "" && pr.requester != reporter {
		return "", false
	}
	g.deleteRefLocked(ref, pr) // single use

	qk := quarKey{pr.conn, gid, pid}
	if _, exists := g.quarantine[qk]; !exists && len(g.quarantine) >= g.o.MaxQuarantine {
		g.evictQuarLocked(now)
	}
	g.quarantine[qk] = now.Add(g.o.QuarantineFor)
	if cg := g.conns[pr.conn]; cg != nil {
		cg.quar[qk] = struct{}{}
	}
	if reporter == pr.member {
		return pr.member, false
	}

	key := [2]string{gid, pr.member}
	set := g.reports[key]
	if set == nil {
		if len(g.reports) >= g.o.MaxReportTargets {
			g.evictReportsLocked(now)
		}
		set = map[string]time.Time{}
		g.reports[key] = set
	}
	// set holds at most MaxReporters entries, so this scan is bounded.
	oldest, oldestAt := "", now
	for who, at := range set {
		if now.Sub(at) >= g.o.ReportWindow {
			delete(set, who)
			continue
		}
		if oldest == "" || at.Before(oldestAt) {
			oldest, oldestAt = who, at
		}
	}
	_, seen := set[reporter]
	if !seen && len(set) >= g.o.MaxReporters && oldest != "" {
		delete(set, oldest)
	}
	set[reporter] = now
	return pr.member, !seen && len(set) == g.o.ReportThreshold
}

// Prune drops expired refs, quarantines and report windows.
func (g *GroupHub) Prune() {
	now := g.o.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	for ref, pr := range g.refs {
		if !now.Before(pr.expire) {
			g.deleteRefLocked(ref, pr)
		}
	}
	for k, until := range g.quarantine {
		if !now.Before(until) {
			g.deleteQuarLocked(k)
		}
	}
	// Revocation / revision marks only need to outlive an in-flight database
	// check or registration (milliseconds); MarkTTL (15m) is a wide margin.
	for k, m := range g.revoked {
		if now.Sub(m.at) >= g.o.MarkTTL {
			delete(g.revoked, k)
		}
	}
	for k, pr := range g.postRevs {
		if now.Sub(pr.at) >= g.o.MarkTTL {
			delete(g.postRevs, k)
		}
	}
	for key, set := range g.reports {
		for who, at := range set {
			if now.Sub(at) >= g.o.ReportWindow {
				delete(set, who)
			}
		}
		if len(set) == 0 {
			delete(g.reports, key)
		}
	}
}

// ---- remote commands ----

// ErrOwnerStale: the issuing owner's authorization (or the whole group) was
// revoked — owner transfer, kick, leave or dissolve — after the generation
// snapshot the caller verified ownership against, so the command is not
// sent (P0-06).
var ErrOwnerStale = errors.New("owner authorization revoked before the command was sent")

// Command pushes group_cmd to one connection of target in gid and waits up
// to timeout for its group_cmd_result.
//
// owner is the issuing owner's member ID and ownerGen the AuthGen snapshot
// taken BEFORE the caller's database re-check of that ownership. Under the
// Hub lock — the same lock Revoke / SetRole take to record a revocation —
// the command is refused with ErrOwnerStale when (gid, owner) or the whole
// gid was revoked after ownerGen, so a transfer, kick or dissolve committed
// after the check can never be followed by a group_cmd from the old owner
// (P0-06).
func (g *GroupHub) Command(ctx context.Context, gid, owner string, ownerGen uint64, target, cmdID, encryptedCmd string,
	timeout time.Duration) (string, error) {
	reqID := newReqID()
	w := &cmdWait{ch: make(chan cmdOutcome, 1)}
	frame := mustJSON(map[string]string{"type": "group_cmd", "req_id": reqID, "group_id": gid,
		"cmd_id": cmdID, "encrypted_cmd": encryptedCmd})

	// The generation check, target pick, registration and enqueue share ONE
	// g.mu critical section, so a Revoke / SetRole either completes before
	// the check (ErrOwnerStale) or runs after the frame is already queued —
	// never in between (P0-06). Hub.Enqueue is a non-blocking channel send
	// that takes neither h.mu nor g.mu (Revoke already calls it under g.mu),
	// so holding g.mu across it cannot deadlock.
	g.mu.Lock()
	if g.revokedSinceLocked(gid, owner, ownerGen) {
		g.mu.Unlock()
		return "", ErrOwnerStale
	}
	for c := range g.members[gid] {
		if g.conns[c].groups[gid].memberID == target {
			w.conn = c
			break
		}
	}
	if w.conn == nil {
		g.mu.Unlock()
		return "", ErrTargetOffline
	}
	g.cmds[reqID] = w
	if !g.h.Enqueue(w.conn, frame) {
		delete(g.cmds, reqID)
		g.mu.Unlock()
		return "", ErrProviderBusy
	}
	g.mu.Unlock()

	cancel := func() bool {
		g.mu.Lock()
		defer g.mu.Unlock()
		if _, ok := g.cmds[reqID]; !ok {
			return false
		}
		delete(g.cmds, reqID)
		return true
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var abort error
	select {
	case out := <-w.ch:
		return out.reply, out.err
	case <-timer.C:
		abort = ErrTimeout
	case <-ctx.Done():
		abort = ctx.Err()
	}
	if cancel() {
		return "", abort
	}
	out := <-w.ch // delivered while we were giving up
	return out.reply, out.err
}

// DeliverCmd hands a group_cmd_result from c to the waiting command.
// Unknown req_ids and replies from another connection are ignored.
func (g *GroupHub) DeliverCmd(c *Conn, reqID, encryptedReply string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	w, ok := g.cmds[reqID]
	if !ok || w.conn != c {
		return false
	}
	delete(g.cmds, reqID)
	w.ch <- cmdOutcome{reply: encryptedReply}
	return true
}
