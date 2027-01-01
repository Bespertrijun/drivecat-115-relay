package api

// Post, challenge, event, command and bind-code handlers
// (GROUPS_PROTOCOL.md §9.5–§9.8). Shared plumbing lives in group_common.go.

import (
	"errors"
	"math"
	"net/http"
	"time"

	"github.com/Bespertrijun/drivecat-115-relay/internal/hub"
	"github.com/Bespertrijun/drivecat-115-relay/internal/store"
)

// registerPostRoutes mounts the post / challenge / event / command /
// bind-code endpoints.
func (g *groupAPI) registerPostRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/v1/groups/{gid}/posts", routes(on(http.MethodGet, g.handleListPosts),
		on(http.MethodPost, g.handleCreatePost)))
	mux.HandleFunc("/v1/groups/{gid}/posts/{pid}", routes(on(http.MethodGet, g.handleGetPost),
		on(http.MethodPut, g.handleUpdatePost), on(http.MethodDelete, g.handleDeletePost)))
	mux.HandleFunc("/v1/groups/{gid}/posts/{pid}/report-invalid", routes(on(http.MethodPost, g.handleReport(true)),
		on(http.MethodDelete, g.handleReport(false))))
	mux.HandleFunc("/v1/groups/{gid}/posts/{pid}/handoff-token", routes(on(http.MethodPost, g.handleHandoffToken)))
	mux.HandleFunc("/v1/groups/{gid}/posts/{pid}/handoff-refresh", routes(on(http.MethodPost, g.handleHandoffRefresh)))
	mux.HandleFunc("/v1/groups/{gid}/posts/{pid}/challenge", routes(on(http.MethodPost, g.handleGroupChallenge)))
	mux.HandleFunc("/v1/groups/{gid}/posts/{pid}/challenge-feedback", routes(on(http.MethodPost, g.handleFeedback)))
	mux.HandleFunc("/v1/groups/{gid}/events", routes(on(http.MethodGet, g.handleListEvents)))
	mux.HandleFunc("/v1/groups/{gid}/commands", routes(on(http.MethodPost, g.handleCommand)))
	mux.HandleFunc("/v1/groups/{gid}/bind-codes", routes(on(http.MethodGet, g.handleListBindCodes),
		on(http.MethodPost, g.handlePutBindCode)))
	mux.HandleFunc("/v1/groups/{gid}/bind-codes/{mid}", routes(on(http.MethodDelete, g.handleDeleteBindCode)))
}

// ---- views and helpers ----

type postView struct {
	PostID             string `json:"post_id"`
	Seq                int64  `json:"seq"`
	AuthorMemberID     string `json:"author_member_id"`
	Revision           int64  `json:"revision"`
	ChangeVer          int64  `json:"change_ver"`
	EncryptedCard      string `json:"encrypted_card"`
	ManifestSize       int    `json:"manifest_size"`
	InvalidReports     int    `json:"invalid_reports"`
	MyReport           bool   `json:"my_report"`
	CreatedAt          int64  `json:"created_at"`
	UpdatedAt          int64  `json:"updated_at"`
	EncryptedManifest  string `json:"encrypted_manifest,omitempty"`
	OnlineSeeders      *int   `json:"online_seeders,omitempty"`
	HandoffExpireAt    int64  `json:"handoff_expire_at,omitempty"`
	HandoffMaxExpireAt int64  `json:"handoff_max_expire_at,omitempty"`
}

func viewPost(p *store.Post) postView {
	return postView{PostID: p.ID, Seq: p.Seq, AuthorMemberID: p.AuthorMemberID, Revision: p.Revision,
		ChangeVer: p.ChangeVer, EncryptedCard: b64(p.EncryptedCard), ManifestSize: p.ManifestSize,
		InvalidReports: p.InvalidReports, MyReport: p.MyReport, CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt}
}

// pathPost reads {pid}; a malformed id is simply not found.
func pathPost(w http.ResponseWriter, r *http.Request) (string, bool) {
	pid := r.PathValue("pid")
	if !validShareID(pid) {
		writeError(w, http.StatusNotFound, errPostNotFound, "")
		return "", false
	}
	return pid, true
}

func limitKey(gid, mid string) string { return gid + "|" + mid }

// extendForBigBody gives a large request body (and its response) the same
// read / write window as POST /v1/shares.
func (g *groupAPI) extendForBigBody(w http.ResponseWriter) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(createReadTimeout))
	_ = rc.SetWriteDeadline(time.Now().Add(createReadTimeout + g.s.writeTimeout))
}

func extendWrite(w http.ResponseWriter, d time.Duration) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(d))
}

type postBody struct {
	PostID            *string `json:"post_id"`
	Revision          *int64  `json:"revision"`
	EncryptedCard     *string `json:"encrypted_card"`
	EncryptedManifest *string `json:"encrypted_manifest"`
}

func (g *groupAPI) decodePost(req *postBody) (card, manifest []byte, rerr *groupReqErr) {
	if card, rerr = decodeSealed("encrypted_card", req.EncryptedCard, sealCard); rerr != nil {
		return nil, nil, rerr
	}
	if manifest, rerr = decodeSealed("encrypted_manifest", req.EncryptedManifest, g.s.cfg.MaxManifestBytes); rerr != nil {
		return nil, nil, rerr
	}
	return card, manifest, nil
}

// ---- §9.5 posts ----

func (g *groupAPI) handleListPosts(w http.ResponseWriter, r *http.Request) {
	c, ok := g.authMember(w, r, false)
	if !ok {
		return
	}
	since, ok1 := queryInt(r, "since_ver", 0, 0, math.MaxInt64)
	limit, ok2 := queryInt(r, "limit", postsPageDefault, 1, postsPageMax)
	if !ok1 || !ok2 {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "since_ver must be >= 0 and limit between 1 and 500")
		return
	}
	q := store.PostQuery{Since: since, Limit: int(limit), MaxBytes: postsPageBytes}
	// Full-snapshot continuation (2.2): an opaque cursor from next_cursor.
	// It is bounded by the snapshot's posts_ver and never consults the
	// tombstone GC watermark, so page 2+ cannot bounce back to reset=true.
	if raw := r.URL.Query().Get("cursor"); raw != "" {
		snap, after, valid := parsePostCursor(raw)
		if !valid {
			writeError(w, http.StatusBadRequest, errInvalidRequest, "cursor is malformed; restart with since_ver=0")
			return
		}
		q.Cursor, q.SnapVer, q.After = true, snap, after
	}
	gid := c.group.ID
	ch, err := g.s.store.ListPostChanges(r.Context(), gid, c.member.ID, q)
	if g.storeErr(w, err, gid) {
		return
	}
	posts := make([]postView, 0, len(ch.Posts))
	for _, p := range ch.Posts {
		posts = append(posts, viewPost(p))
	}
	resp := map[string]any{
		"posts_ver": ch.PostsVer, "reset": ch.Reset, "has_more": ch.HasMore, "next_since_ver": ch.NextSinceVer,
		"posts": posts, "deleted_post_ids": ch.DeletedPostIDs, "online": g.gh.SeedersByPost(gid),
		"full": ch.Full,
	}
	if ch.Full {
		resp["snapshot_ver"] = ch.SnapVer
		if ch.HasMore {
			resp["next_cursor"] = formatPostCursor(ch.SnapVer, ch.NextAfter)
		}
	}
	extendWrite(w, 60*time.Second)
	writeJSON(w, http.StatusOK, resp)
}

func (g *groupAPI) handleCreatePost(w http.ResponseWriter, r *http.Request) {
	c, ok := g.authMember(w, r, false)
	if !ok {
		return
	}
	g.extendForBigBody(w)
	var req postBody
	if !readBody(w, r, g.s.cfg.CreateBodyLimit(), &req) {
		return
	}
	if req.PostID == nil || !validShareID(*req.PostID) {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "post_id must be 12 [A-Za-z0-9] characters")
		return
	}
	if req.Revision != nil && *req.Revision != 1 {
		writeError(w, http.StatusConflict, errVersionConflict, "a new post starts at revision 1")
		return
	}
	card, manifest, rerr := g.decodePost(&req)
	if rerr != nil {
		rerr.write(w)
		return
	}
	gid, mid := c.group.ID, c.member.ID
	if allowed, retry := g.postLimit.Allow(limitKey(gid, mid)); !allowed {
		writeRetry(w, retry, errRateLimited, "too many posts from this member")
		return
	}
	p := &store.Post{GroupID: gid, ID: *req.PostID, AuthorMemberID: mid, EncryptedCard: card, EncryptedManifest: manifest}
	res, err := g.s.store.CreatePost(r.Context(), p, g.postLimits(), g.unix())
	if g.storeErr(w, err, gid) {
		return
	}
	g.gh.DropPosts(gid, res.Evicted...)
	g.publish(res.Events...)
	g.s.log.Info("group post created", "group_id", gid, "post_id", p.ID, "seq", res.Seq,
		"manifest_size", len(manifest), "evicted", len(res.Evicted))
	evicted := res.Evicted
	if evicted == nil {
		evicted = []string{}
	}
	writeJSON(w, http.StatusCreated, map[string]any{"post_id": p.ID, "seq": res.Seq, "revision": res.Revision,
		"change_ver": res.ChangeVer, "evicted_post_ids": evicted})
}

func (g *groupAPI) handleGetPost(w http.ResponseWriter, r *http.Request) {
	pid, ok := pathPost(w, r)
	if !ok {
		return
	}
	c, ok := g.authPostAccess(w, r)
	if !ok {
		return
	}
	p, err := g.s.store.GetPost(r.Context(), c.group.ID, pid, c.member.ID, true)
	if g.storeErr(w, err, c.group.ID) {
		return
	}
	v := viewPost(p)
	v.EncryptedManifest = b64(p.EncryptedManifest)
	n := g.gh.Seeders(c.group.ID, pid)
	v.OnlineSeeders = &n
	if c.handoffExp > 0 {
		v.HandoffExpireAt = c.handoffExp
		v.HandoffMaxExpireAt = c.handoffMaxExp
	}
	extendWrite(w, 60*time.Second)
	writeJSON(w, http.StatusOK, v)
}

func (g *groupAPI) handleUpdatePost(w http.ResponseWriter, r *http.Request) {
	pid, ok := pathPost(w, r)
	if !ok {
		return
	}
	c, ok := g.authMember(w, r, false)
	if !ok {
		return
	}
	g.extendForBigBody(w)
	var req postBody
	if !readBody(w, r, g.s.cfg.CreateBodyLimit(), &req) {
		return
	}
	if req.Revision == nil {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "revision is required")
		return
	}
	card, manifest, rerr := g.decodePost(&req)
	if rerr != nil {
		rerr.write(w)
		return
	}
	gid := c.group.ID
	p := &store.Post{GroupID: gid, ID: pid, AuthorMemberID: c.member.ID, Revision: *req.Revision,
		EncryptedCard: card, EncryptedManifest: manifest}
	res, err := g.s.store.UpdatePost(r.Context(), p, g.postLimits(), g.unix())
	if g.storeErr(w, err, gid) {
		return
	}
	// Evicted posts are gone; the updated post moves to a new revision. BumpPost
	// drops only routes of older revisions and refuses stale re-registrations
	// or in-flight answers for them (2.8). Seeders re-check (size, sha1)
	// against the new revision and re-register.
	g.gh.DropPosts(gid, res.Evicted...)
	g.gh.BumpPost(gid, pid, res.Revision)
	g.publish(res.Events...)
	g.s.log.Info("group post updated", "group_id", gid, "post_id", pid, "revision", res.Revision,
		"manifest_size", len(manifest), "evicted", len(res.Evicted))
	writeJSON(w, http.StatusOK, map[string]any{"revision": res.Revision, "change_ver": res.ChangeVer})
}

func (g *groupAPI) handleDeletePost(w http.ResponseWriter, r *http.Request) {
	pid, ok := pathPost(w, r)
	if !ok {
		return
	}
	c, ok := g.authMember(w, r, false)
	if !ok {
		return
	}
	gid := c.group.ID
	// The author / current-owner right is re-derived inside the store's write
	// transaction (P0-06); no pre-computed owner flag is trusted.
	ev, err := g.s.store.DeletePost(r.Context(), gid, pid, c.member.ID, g.postLimits(), g.unix())
	if g.storeErr(w, err, gid) {
		return
	}
	g.gh.DropPosts(gid, pid)
	g.publish(ev)
	g.s.log.Info("group post deleted", "group_id", gid, "post_id", pid, "owner_at_auth", c.isOwner())
	w.WriteHeader(http.StatusNoContent)
}

func (g *groupAPI) handleReport(add bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pid, ok := pathPost(w, r)
		if !ok {
			return
		}
		c, ok := g.authMember(w, r, false)
		if !ok {
			return
		}
		_, err := g.s.store.ReportInvalid(r.Context(), c.group.ID, pid, c.member.ID, add, g.unix())
		if g.storeErr(w, err, c.group.ID) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func (g *groupAPI) handleHandoffToken(w http.ResponseWriter, r *http.Request) {
	pid, ok := pathPost(w, r)
	if !ok {
		return
	}
	c, ok := g.authMember(w, r, false)
	if !ok {
		return
	}
	gid := c.group.ID
	if _, err := g.s.store.GetPost(r.Context(), gid, pid, c.member.ID, false); g.storeErr(w, err, gid) {
		return
	}
	now := g.unix()
	exp := now + handoffTTL
	maxExp := now + handoffMaxTTL
	tok := g.signHandoff(gid, pid, c.member.ID, exp, maxExp)
	g.s.log.Info("handoff token issued", "group_id", gid, "post_id", pid, "member_id", c.member.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"handoff_token": tok,
		"expire_at":     exp,
		"max_expire_at": maxExp,
	})
}

// handleHandoffRefresh performs stateless sliding renewal of an active
// X-Handoff-Token (GROUPS_PROTOCOL.md §8.1): extends exp by handoffTTL up to
// the token's immutable max_exp ceiling after confirming the member is still
// active and the post still exists.
func (g *groupAPI) handleHandoffRefresh(w http.ResponseWriter, r *http.Request) {
	pid, ok := pathPost(w, r)
	if !ok {
		return
	}
	grp, ok := g.loadGroup(w, r)
	if !ok || g.lockedOut(w, r, grp.ID) {
		return
	}
	tok := r.Header.Get("X-Handoff-Token")
	if tok == "" {
		g.authFailed(w, r, grp.ID, errInvalidHandoff)
		return
	}
	now := g.unix()
	mid, _, maxExp, authentic, valid := g.verifyHandoff(tok, grp.ID, pid, now)
	if !authentic {
		g.authFailed(w, r, grp.ID, errInvalidHandoff)
		return
	}
	var m *store.Member
	if valid {
		var err error
		m, err = g.s.store.GetMember(r.Context(), grp.ID, mid)
		if err != nil && !errors.Is(err, store.ErrMemberNotFound) {
			g.storeErr(w, err, grp.ID)
			return
		}
	}
	if m == nil || m.Status != store.StatusActive {
		writeError(w, http.StatusForbidden, errInvalidHandoff, "")
		return
	}
	if allowed, retry := g.cmdLimit.Allow("handoff|" + limitKey(grp.ID, m.ID)); !allowed {
		writeRetry(w, retry, errRateLimited, "too many handoff token refreshes")
		return
	}
	if _, err := g.s.store.GetPost(r.Context(), grp.ID, pid, m.ID, false); g.storeErr(w, err, grp.ID) {
		return
	}
	g.touch(r.Context(), m)
	newExp := now + handoffTTL
	if newExp > maxExp {
		newExp = maxExp
	}
	newTok := g.signHandoff(grp.ID, pid, m.ID, newExp, maxExp)
	g.s.log.Info("handoff token refreshed", "group_id", grp.ID, "post_id", pid, "member_id", m.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"handoff_token": newTok,
		"expire_at":     newExp,
		"max_expire_at": maxExp,
	})
}

// ---- §9.6 group challenge ----

func (g *groupAPI) handleGroupChallenge(w http.ResponseWriter, r *http.Request) {
	pid, ok := pathPost(w, r)
	if !ok {
		return
	}
	c, ok := g.authPostAccess(w, r)
	if !ok {
		return
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(15 * time.Second))
	var req struct {
		ItemID *string  `json:"item_id"`
		Start  *int64   `json:"start"`
		End    *int64   `json:"end"`
		TS     *int64   `json:"ts"`
		MAC    *string  `json:"mac"`
		Avoid  []string `json:"avoid"`
	}
	if !readBody(w, r, smallBodyLimit, &req) {
		return
	}
	if req.ItemID == nil || req.Start == nil || req.End == nil || req.TS == nil || req.MAC == nil {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "item_id, start, end, ts and mac are required")
		return
	}
	item, valid := hub.ParseItemID(*req.ItemID)
	if !valid {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "item_id must be a canonical decimal integer 1..2147483647")
		return
	}
	if !isLowerHex(*req.MAC, 64) {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "mac must be 64 lowercase hex characters")
		return
	}
	start, end := *req.Start, *req.End
	// end-start cannot overflow because start >= 0 is checked first.
	if start < 0 || end < start || end-start >= g.s.cfg.MaxRangeBytes {
		writeError(w, http.StatusBadRequest, errInvalidRange, "require 0 <= start <= end and end-start+1 <= max range")
		return
	}
	if len(req.Avoid) > maxAvoidRefs {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "avoid has at most 6 entries")
		return
	}
	for _, ref := range req.Avoid {
		if ref == "" || len(ref) > 64 {
			writeError(w, http.StatusBadRequest, errInvalidRequest, "avoid entries must be provider_ref strings")
			return
		}
	}
	gid := c.group.ID
	if allowed, retry := g.challengeLimit.Allow(limitKey(gid, c.member.ID)); !allowed {
		writeRetry(w, retry, errRateLimited, "too many challenges from this member")
		return
	}
	if _, err := g.s.store.GetPost(r.Context(), gid, pid, c.member.ID, false); g.storeErr(w, err, gid) {
		return
	}
	extendWrite(w, g.s.cfg.ChallengeTimeout+30*time.Second)
	// The provider_ref handed out is bound to this caller: only they may send
	// challenge-feedback for it, once (2.11).
	res, err := g.gh.Challenge(r.Context(), hub.GroupChallenge{GroupID: gid, PostID: pid, ItemID: *req.ItemID,
		Item: item, Start: start, End: end, TS: *req.TS, MAC: *req.MAC, Avoid: req.Avoid,
		RequesterMemberID: c.member.ID}, g.s.cfg.ChallengeTimeout)
	switch {
	case errors.Is(err, hub.ErrSeedOffline):
		writeError(w, http.StatusServiceUnavailable, errSeedOffline, "")
	case err != nil:
		// Client went away (context cancelled): nothing useful to send.
		g.s.log.Debug("group challenge aborted", "group_id", gid, "post_id", pid, "err", err)
	default:
		status, body := groupChallengeHTTP(res)
		writeJSON(w, status, body)
	}
}

// groupChallengeHTTP maps a group challenge outcome to the §9.6 response.
func groupChallengeHTTP(res hub.GroupChallengeResult) (int, any) {
	if res.OK {
		return http.StatusOK, map[string]string{"sha1": res.SHA1, "provider_ref": res.ProviderRef}
	}
	if res.Malformed {
		return http.StatusBadGateway, errorBody{Error: errProviderError, Message: "malformed provider response"}
	}
	msg := truncateRunes(res.Message, 200)
	switch res.Code {
	case "rejected":
		return http.StatusForbidden, errorBody{Error: errChallengeReject, Message: msg}
	case "bad_request":
		return http.StatusBadRequest, errorBody{Error: errInvalidRange, Message: msg}
	case "clock_skew":
		return http.StatusForbidden, errorBody{Error: errClockSkew, Message: msg}
	case "limit_exceeded":
		return http.StatusForbidden, errorBody{Error: errLimitExceeded, Message: msg}
	case "busy":
		return http.StatusTooManyRequests, errorBody{Error: errProviderBusy, Message: msg}
	case "timeout":
		return http.StatusGatewayTimeout, errorBody{Error: errChallengeTimeout, Message: msg}
	case "not_found":
		return http.StatusNotFound, errorBody{Error: errItemNotFound, Message: msg}
	default: // "error" and unknown codes
		return http.StatusBadGateway, errorBody{Error: errProviderError, Message: msg}
	}
}

// handleFeedback quarantines the provider behind a ref that produced a
// bad hash. It always answers 204 so it cannot be used to probe refs.
func (g *groupAPI) handleFeedback(w http.ResponseWriter, r *http.Request) {
	pid, ok := pathPost(w, r)
	if !ok {
		return
	}
	c, ok := g.authPostAccess(w, r)
	if !ok {
		return
	}
	var req struct {
		ProviderRef *string `json:"provider_ref"`
	}
	if !readBody(w, r, smallBodyLimit, &req) {
		return
	}
	if req.ProviderRef == nil || *req.ProviderRef == "" || len(*req.ProviderRef) > 64 {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "provider_ref is required")
		return
	}
	gid := c.group.ID
	if allowed, retry := g.challengeLimit.Allow(limitKey(gid, c.member.ID)); !allowed {
		writeRetry(w, retry, errRateLimited, "too many challenges from this member")
		return
	}
	if _, err := g.s.store.GetPost(r.Context(), gid, pid, c.member.ID, false); err != nil {
		if errors.Is(err, store.ErrPostNotFound) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		g.storeErr(w, err, gid)
		return
	}
	bad, alert := g.gh.Feedback(gid, pid, *req.ProviderRef, c.member.ID)
	if alert {
		g.event(r.Context(), gid, "provider_misbehaving", store.RoleOwner, bad, map[string]any{"post_id": pid})
		g.s.log.Warn("group seeder reported by several members", "group_id", gid, "member_id", bad)
	} else if bad != "" {
		g.s.log.Info("group seeder quarantined", "group_id", gid, "post_id", pid, "member_id", bad)
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- §9.7 events ----

func (g *groupAPI) handleListEvents(w http.ResponseWriter, r *http.Request) {
	c, ok := g.authMember(w, r, false)
	if !ok {
		return
	}
	after, ok1 := queryInt(r, "after_id", 0, 0, math.MaxInt64)
	limit, ok2 := queryInt(r, "limit", eventsPageDefault, 1, eventsPageMax)
	if !ok1 || !ok2 {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "after_id must be >= 0 and limit between 1 and 500")
		return
	}
	page, err := g.s.store.ListEvents(r.Context(), c.group.ID, c.member.Role, after, int(limit))
	if g.storeErr(w, err, c.group.ID) {
		return
	}
	events := make([]eventView, 0, len(page.Events))
	for _, ev := range page.Events {
		events = append(events, viewEvent(ev))
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events, "last_event_id": page.LastEventID,
		"has_more": page.HasMore, "truncated": page.Truncated})
}

// ---- §9.8 remote commands and bind codes ----

func (g *groupAPI) handleCommand(w http.ResponseWriter, r *http.Request) {
	c, ok := g.authOwner(w, r)
	if !ok {
		return
	}
	var req struct {
		TargetMemberID *string `json:"target_member_id"`
		CmdID          *string `json:"cmd_id"`
		EncryptedCmd   *string `json:"encrypted_cmd"`
	}
	if !readBody(w, r, smallBodyLimit+sealCmd*2, &req) {
		return
	}
	if req.TargetMemberID == nil || !validShareID(*req.TargetMemberID) || req.CmdID == nil || !isLowerHex(*req.CmdID, 16) {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "target_member_id and cmd_id (16 lowercase hex) are required")
		return
	}
	if _, rerr := decodeSealed("encrypted_cmd", req.EncryptedCmd, sealCmd); rerr != nil {
		rerr.write(w)
		return
	}
	gid, target, owner := c.group.ID, *req.TargetMemberID, c.member.ID
	if allowed, retry := g.cmdLimit.Allow(limitKey(gid, owner)); !allowed {
		writeRetry(w, retry, errRateLimited, "too many remote commands")
		return
	}
	// authOwner ran before the body was read (P0-06): snapshot the Hub's
	// revocation generation, then re-verify in the database that the caller
	// is still the group's current active owner. GroupHub.Command re-checks
	// the snapshot under the Hub lock, so a transfer / kick / dissolve that
	// commits after this check still stops the group_cmd.
	ownerGen := g.gh.AuthGen()
	if g.storeErr(w, g.s.store.VerifyActor(r.Context(), gid, store.AsOwner(owner)), gid) {
		return
	}
	m, err := g.s.store.GetMember(r.Context(), gid, target)
	if err != nil && !errors.Is(err, store.ErrMemberNotFound) {
		g.storeErr(w, err, gid)
		return
	}
	if m == nil || m.Status != store.StatusActive || m.ClientType != store.ClientPlugin {
		writeError(w, http.StatusServiceUnavailable, errTargetOffline, "")
		return
	}
	extendWrite(w, commandTimeout+30*time.Second)
	reply, err := g.gh.Command(r.Context(), gid, owner, ownerGen, target, *req.CmdID, *req.EncryptedCmd, commandTimeout)
	switch {
	case err == nil:
		g.s.log.Info("group command answered", "group_id", gid, "target", target)
		writeJSON(w, http.StatusOK, map[string]string{"encrypted_reply": reply})
	case errors.Is(err, hub.ErrOwnerStale):
		// The owner was transferred / kicked or the group dissolved after the
		// re-check: no group_cmd was sent. Report the caller's current status
		// (410 group_dissolved / 403 member_inactive), else 403 owner_only.
		g.s.log.Info("group command refused: owner authorization revoked", "group_id", gid, "owner", owner)
		if verr := g.s.store.VerifyActor(r.Context(), gid, store.AsOwner(owner)); !g.storeErr(w, verr, gid) {
			writeError(w, http.StatusForbidden, errOwnerOnly, "")
		}
	case errors.Is(err, hub.ErrTargetOffline):
		writeError(w, http.StatusServiceUnavailable, errTargetOffline, "")
	case errors.Is(err, hub.ErrProviderBusy):
		writeError(w, http.StatusTooManyRequests, errProviderBusy, "target is not reading its connection")
	case errors.Is(err, hub.ErrTimeout), errors.Is(err, hub.ErrProviderGone):
		writeError(w, http.StatusGatewayTimeout, errCommandTimeout, "")
	default:
		g.s.log.Debug("group command aborted", "group_id", gid, "err", err)
	}
}

func (g *groupAPI) handlePutBindCode(w http.ResponseWriter, r *http.Request) {
	c, ok := g.authMember(w, r, false)
	if !ok {
		return
	}
	if c.member.ClientType != store.ClientPlugin {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "only plugin members can register bind codes")
		return
	}
	var req struct {
		EncryptedBind *string `json:"encrypted_bind"`
	}
	if !readBody(w, r, smallBodyLimit, &req) {
		return
	}
	blob, rerr := decodeSealed("encrypted_bind", req.EncryptedBind, sealBind)
	if rerr != nil {
		rerr.write(w)
		return
	}
	gid, mid := c.group.ID, c.member.ID
	// Each registration notifies the owner: share the command budget.
	if allowed, retry := g.cmdLimit.Allow("bind|" + limitKey(gid, mid)); !allowed {
		writeRetry(w, retry, errRateLimited, "too many bind codes")
		return
	}
	now := g.unix()
	err := g.s.store.PutBindCode(r.Context(), &store.BindCode{GroupID: gid, MemberID: mid, EncryptedBind: blob,
		ExpireAt: now + bindCodeTTL, CreatedAt: now})
	if g.storeErr(w, err, gid) {
		return
	}
	g.event(r.Context(), gid, "bind_code_registered", store.RoleOwner, mid, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (g *groupAPI) handleListBindCodes(w http.ResponseWriter, r *http.Request) {
	c, ok := g.authOwner(w, r)
	if !ok {
		return
	}
	// Optional keyset paging (2.18): limit 1..500 (default 200) and the
	// cursor (after_created_at, after_member_id) from a previous next_cursor.
	limit, okLimit := queryInt(r, "limit", bindCodesPageDefault, 1, bindCodesPageMax)
	afterAt, okAt := queryInt(r, "after_created_at", 0, 0, math.MaxInt64)
	afterMid := r.URL.Query().Get("after_member_id")
	_, hasAt := r.URL.Query()["after_created_at"]
	if !okLimit || !okAt || hasAt != (afterMid != "") || (afterMid != "" && !validShareID(afterMid)) {
		writeError(w, http.StatusBadRequest, errInvalidRequest,
			"limit must be 1..500; after_created_at and after_member_id must be sent together")
		return
	}
	cur := store.BindCursor{CreatedAt: afterAt, MemberID: afterMid}
	codes, more, err := g.s.store.ListBindCodes(r.Context(), c.group.ID, g.unix(), cur, int(limit))
	if g.storeErr(w, err, c.group.ID) {
		return
	}
	out := make([]map[string]any, 0, len(codes))
	used := 0
	var last *store.BindCode
	for _, b := range codes {
		enc := b64(b.EncryptedBind)
		// Byte budget per page (2.18); the first code always fits.
		if len(out) > 0 && used+len(enc) > bindCodesPageBytes {
			more = true
			break
		}
		used += len(enc)
		// digest must be echoed by DELETE …/bind-codes/{mid}?digest= (P0-04).
		out = append(out, map[string]any{"member_id": b.MemberID, "encrypted_bind": enc,
			"digest": b.Digest(), "expire_at": b.ExpireAt, "created_at": b.CreatedAt})
		last = b
	}
	resp := map[string]any{"bind_codes": out, "has_more": more}
	if more && last != nil {
		// Resume after the last code actually returned, so a byte-cut page
		// never skips codes.
		resp["next_cursor"] = map[string]any{"after_created_at": last.CreatedAt, "after_member_id": last.MemberID}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (g *groupAPI) handleDeleteBindCode(w http.ResponseWriter, r *http.Request) {
	c, ok := g.authOwner(w, r)
	if !ok {
		return
	}
	mid, ok := pathMember(w, r)
	if !ok {
		return
	}
	// Atomic one-shot consumption (P0-04): the caller must echo the digest
	// returned by GET …/bind-codes (hex SHA-256 of encrypted_bind). Only the
	// exact code that was read can be consumed, at most once; a replaced,
	// expired, already consumed code or an inactive member → 404
	// bind_code_not_found, and the client must NOT treat the code as bound.
	digest := r.URL.Query().Get("digest")
	if digest == "" {
		digest = r.Header.Get("X-Bind-Digest")
	}
	if !isLowerHex(digest, 64) {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "digest (64 lowercase hex, from GET bind-codes) is required")
		return
	}
	gid := c.group.ID
	err := g.s.store.ConsumeBindCode(r.Context(), gid, mid, digest, store.AsOwner(c.member.ID), g.unix())
	if g.storeErr(w, err, gid) {
		return
	}
	g.s.log.Info("group bind code consumed", "group_id", gid, "member_id", mid)
	w.WriteHeader(http.StatusNoContent)
}
