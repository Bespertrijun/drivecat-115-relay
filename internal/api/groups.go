package api

// Group, membership and invite handlers (GROUPS_PROTOCOL.md §9.1–§9.4).
// Posts, challenges, events, commands and bind codes: group_posts.go.

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Bespertrijun/drivecat-115-relay/internal/store"
)

// ---- method dispatch (JSON 405s, like the share routes) ----

type methodHandler struct {
	method string
	h      http.HandlerFunc
}

func on(method string, h http.HandlerFunc) methodHandler { return methodHandler{method, h} }

func dispatch(w http.ResponseWriter, r *http.Request, hs ...methodHandler) {
	names := make([]string, 0, len(hs))
	for _, x := range hs {
		if r.Method == x.method {
			x.h(w, r)
			return
		}
		names = append(names, x.method)
	}
	methodNotAllowed(w, strings.Join(names, ", "))
}

func routes(hs ...methodHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { dispatch(w, r, hs...) }
}

// registerGroupRoutes mounts the group / member / invite endpoints.
func (g *groupAPI) registerGroupRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/v1/groups", routes(on(http.MethodPost, g.handleCreateGroup)))
	mux.HandleFunc("/v1/groups/{gid}", routes(on(http.MethodGet, g.handleGetGroup),
		on(http.MethodPatch, g.handlePatchGroup), on(http.MethodDelete, g.handleDissolve)))
	mux.HandleFunc("/v1/groups/{gid}/join", routes(on(http.MethodPost, g.handleJoin)))
	mux.HandleFunc("/v1/groups/{gid}/me", routes(on(http.MethodGet, g.handleGetMe), on(http.MethodPatch, g.handlePatchMe)))
	mux.HandleFunc("/v1/groups/{gid}/leave", routes(on(http.MethodPost, g.handleLeave)))
	mux.HandleFunc("/v1/groups/{gid}/invites", routes(on(http.MethodGet, g.handleListInvites),
		on(http.MethodPost, g.handleCreateInvite)))
	mux.HandleFunc("/v1/groups/{gid}/invites/{iid}", routes(on(http.MethodDelete, g.handleRevokeInvite)))
	mux.HandleFunc("/v1/groups/{gid}/members", routes(on(http.MethodGet, g.handleListMembers)))
	mux.HandleFunc("/v1/groups/{gid}/members/{mid}", routes(on(http.MethodDelete, g.handleKick)))
	mux.HandleFunc("/v1/groups/{gid}/members/{mid}/approve", routes(on(http.MethodPost, g.handleApprove)))
	mux.HandleFunc("/v1/groups/{gid}/members/{mid}/reject", routes(on(http.MethodPost, g.handleReject)))
	mux.HandleFunc("/v1/groups/{gid}/transfer-owner", routes(on(http.MethodPost, g.handleTransfer)))
}

func boolOr(p *bool) bool { return p != nil && *p }

func (g *groupAPI) unix() int64 { return g.s.now().Unix() }

// ---- views ----

type groupView struct {
	GroupID           string `json:"group_id"`
	OwnerMemberID     string `json:"owner_member_id"`
	EncryptedProfile  string `json:"encrypted_profile"`
	ProfileVersion    int64  `json:"profile_version"`
	RequireApproval   bool   `json:"require_approval"`
	AllowMemberInvite bool   `json:"allow_member_invite"`
	MaxPosts          int    `json:"max_posts"`
	MaxPostsLimit     int    `json:"max_posts_limit"`
	MaxStorageBytes   int64  `json:"max_storage_bytes"`
	UsedStorageBytes  int64  `json:"used_storage_bytes"`
	PostCount         int    `json:"post_count"`
	PostsVer          int64  `json:"posts_ver"`
	LastEventID       int64  `json:"last_event_id"`
	MemberCount       int    `json:"member_count"`
	PendingCount      int    `json:"pending_count"`
	CreatedAt         int64  `json:"created_at"`
	UpdatedAt         int64  `json:"updated_at"`
}

func (g *groupAPI) viewGroup(ctx context.Context, grp *store.Group, owner bool) (groupView, error) {
	count, used, err := g.s.store.GroupStorage(ctx, grp.ID)
	if err != nil {
		return groupView{}, err
	}
	active, pending, err := g.s.store.MemberCounts(ctx, grp.ID)
	if err != nil {
		return groupView{}, err
	}
	last, err := g.s.store.LastEventID(ctx, grp.ID)
	if err != nil {
		return groupView{}, err
	}
	if !owner {
		pending = 0
	}
	return groupView{
		GroupID: grp.ID, OwnerMemberID: grp.OwnerMemberID, EncryptedProfile: b64(grp.EncryptedProfile),
		ProfileVersion: grp.ProfileVersion, RequireApproval: grp.RequireApproval,
		AllowMemberInvite: grp.AllowMemberInvite, MaxPosts: min(grp.MaxPosts, g.s.cfg.MaxPostsPerGroup),
		MaxPostsLimit: g.s.cfg.MaxPostsPerGroup, MaxStorageBytes: g.s.cfg.MaxGroupStorageBytes,
		UsedStorageBytes: used, PostCount: count, PostsVer: grp.PostsVer, LastEventID: last,
		MemberCount: active, PendingCount: pending, CreatedAt: grp.CreatedAt, UpdatedAt: grp.UpdatedAt,
	}, nil
}

func (g *groupAPI) writeGroup(w http.ResponseWriter, r *http.Request, grp *store.Group, owner bool) {
	v, err := g.viewGroup(r.Context(), grp, owner)
	if g.storeErr(w, err, grp.ID) {
		return
	}
	writeJSON(w, http.StatusOK, v)
}

type memberView struct {
	MemberID         string  `json:"member_id"`
	Role             string  `json:"role"`
	Status           string  `json:"status"`
	ClientType       string  `json:"client_type"`
	EncryptedProfile string  `json:"encrypted_profile"`
	CreatedAt        int64   `json:"created_at"`
	ApprovedAt       int64   `json:"approved_at"`
	LastSeenAt       *int64  `json:"last_seen_at,omitempty"`
	Online           *bool   `json:"online,omitempty"`
	InviteID         *string `json:"invite_id,omitempty"`
}

func viewMember(m *store.Member) memberView {
	return memberView{MemberID: m.ID, Role: m.Role, Status: m.Status, ClientType: m.ClientType,
		EncryptedProfile: b64(m.EncryptedProfile), CreatedAt: m.CreatedAt, ApprovedAt: m.ApprovedAt}
}

type inviteView struct {
	InviteID  string `json:"invite_id"`
	CreatedBy string `json:"created_by"`
	MaxUses   int    `json:"max_uses"`
	UsedCount int    `json:"used_count"`
	ExpireAt  *int64 `json:"expire_at"`
	Revoked   bool   `json:"revoked"`
	CreatedAt int64  `json:"created_at"`
}

// ---- §9.1 groups ----

func (g *groupAPI) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	if !g.createAllowed(w, r) {
		return
	}
	var req struct {
		GroupID                *string `json:"group_id"`
		MemberID               *string `json:"member_id"`
		EncryptedProfile       *string `json:"encrypted_profile"`
		EncryptedMemberProfile *string `json:"encrypted_member_profile"`
		RequireApproval        *bool   `json:"require_approval"`
		AllowMemberInvite      *bool   `json:"allow_member_invite"`
	}
	if !readBody(w, r, groupMetaBodyLimit, &req) {
		return
	}
	if req.GroupID == nil || !validShareID(*req.GroupID) || req.MemberID == nil || !validShareID(*req.MemberID) {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "group_id and member_id must be 12 [A-Za-z0-9] characters")
		return
	}
	profile, rerr := decodeSealed("encrypted_profile", req.EncryptedProfile, sealProfile)
	if rerr != nil {
		rerr.write(w)
		return
	}
	memberProfile, rerr := decodeSealed("encrypted_member_profile", req.EncryptedMemberProfile, sealMember)
	if rerr != nil {
		rerr.write(w)
		return
	}
	now := g.unix()
	secret := randomB64URL(32)
	grp := &store.Group{ID: *req.GroupID, EncryptedProfile: profile, ProfileVersion: 1,
		RequireApproval: boolOr(req.RequireApproval), AllowMemberInvite: boolOr(req.AllowMemberInvite),
		MaxPosts: g.s.cfg.MaxPostsPerGroup, CreatedAt: now, UpdatedAt: now}
	owner := &store.Member{ID: *req.MemberID, SecretHash: hashSecret(secret), ClientType: store.ClientPlugin,
		EncryptedProfile: memberProfile, CreatedAt: now, ApprovedAt: now, LastSeenAt: now}
	if err := g.s.store.CreateGroup(r.Context(), grp, owner); g.storeErr(w, err, grp.ID) {
		return
	}
	g.s.log.Info("group created", "group_id", grp.ID, "ip", ipFrom(r))
	writeJSON(w, http.StatusCreated, map[string]any{
		"group_id": grp.ID, "member_id": owner.ID, "member_secret": secret, "role": store.RoleOwner,
		"profile_version": 1, "max_posts": grp.MaxPosts, "created_at": now,
	})
}

func (g *groupAPI) handleGetGroup(w http.ResponseWriter, r *http.Request) {
	c, ok := g.authMember(w, r, false)
	if !ok {
		return
	}
	g.writeGroup(w, r, c.group, c.isOwner())
}

func (g *groupAPI) handlePatchGroup(w http.ResponseWriter, r *http.Request) {
	c, ok := g.authOwner(w, r)
	if !ok {
		return
	}
	var req struct {
		EncryptedProfile  *string `json:"encrypted_profile"`
		ProfileVersion    *int64  `json:"profile_version"`
		RequireApproval   *bool   `json:"require_approval"`
		AllowMemberInvite *bool   `json:"allow_member_invite"`
		MaxPosts          *int    `json:"max_posts"`
	}
	if !readBody(w, r, groupMetaBodyLimit, &req) {
		return
	}
	if (req.EncryptedProfile == nil) != (req.ProfileVersion == nil) {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "encrypted_profile and profile_version must be sent together")
		return
	}
	u := store.GroupUpdate{RequireApproval: req.RequireApproval, AllowMemberInvite: req.AllowMemberInvite, MaxPosts: req.MaxPosts}
	if req.EncryptedProfile != nil {
		b, rerr := decodeSealed("encrypted_profile", req.EncryptedProfile, sealProfile)
		if rerr != nil {
			rerr.write(w)
			return
		}
		u.EncryptedProfile, u.ProfileVersion = b, *req.ProfileVersion
	}
	if lim := g.s.cfg.MaxPostsPerGroup; req.MaxPosts != nil && (*req.MaxPosts < 1 || *req.MaxPosts > lim) {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "max_posts must be between 1 and "+strconv.Itoa(lim))
		return
	}
	grp, err := g.s.store.UpdateGroup(r.Context(), c.group.ID, u, store.AsOwner(c.member.ID), g.unix())
	if g.storeErr(w, err, c.group.ID) {
		return
	}
	if u.EncryptedProfile != nil {
		g.event(r.Context(), grp.ID, "profile_updated", "", "", map[string]any{"profile_version": grp.ProfileVersion})
	}
	g.writeGroup(w, r, grp, true)
}

func (g *groupAPI) handleDissolve(w http.ResponseWriter, r *http.Request) {
	c, ok := g.authOwner(w, r)
	if !ok {
		return
	}
	now := g.unix()
	expire := now + int64(g.s.cfg.GroupTombstoneTTL/time.Second)
	if err := g.s.store.DissolveGroup(r.Context(), c.group.ID, store.AsOwner(c.member.ID), now, expire); g.storeErr(w, err, c.group.ID) {
		return
	}
	g.gh.Revoke(c.group.ID, "", "dissolved")
	g.s.log.Info("group dissolved", "group_id", c.group.ID)
	w.WriteHeader(http.StatusNoContent)
}

// ---- §9.2 joining and the caller's own membership ----

func (g *groupAPI) handleJoin(w http.ResponseWriter, r *http.Request) {
	grp, ok := g.loadGroup(w, r)
	if !ok || g.lockedOut(w, r, grp.ID) {
		return
	}
	var req struct {
		InviteCode             *string `json:"invite_code"`
		MemberID               *string `json:"member_id"`
		EncryptedMemberProfile *string `json:"encrypted_member_profile"`
		ClientType             *string `json:"client_type"`
	}
	// A maximal 16 KiB sealed member profile is ~22 KiB as base64 (P2-01).
	if !readBody(w, r, memberBodyLimit, &req) {
		return
	}
	if req.MemberID == nil || !validShareID(*req.MemberID) {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "member_id must be 12 [A-Za-z0-9] characters")
		return
	}
	if req.ClientType == nil || (*req.ClientType != store.ClientPlugin && *req.ClientType != store.ClientWeb) {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "client_type must be plugin or web")
		return
	}
	profile, rerr := decodeSealed("encrypted_member_profile", req.EncryptedMemberProfile, sealMember)
	if rerr != nil {
		rerr.write(w)
		return
	}
	// A malformed code is a failed guess like any other.
	if req.InviteCode == nil || !validAlnum(*req.InviteCode, 16) {
		g.authFailed(w, r, grp.ID, errInvalidInvite)
		return
	}
	secret := randomB64URL(32)
	m := &store.Member{GroupID: grp.ID, ID: *req.MemberID, SecretHash: hashSecret(secret),
		ClientType: *req.ClientType, EncryptedProfile: profile}
	err := g.s.store.JoinGroup(r.Context(), hashSecret(*req.InviteCode), m, g.s.cfg.MaxPendingPerGroup, g.unix())
	if errors.Is(err, store.ErrInvalidInvite) {
		g.authFailed(w, r, grp.ID, errInvalidInvite)
		return
	}
	if g.storeErr(w, err, grp.ID) {
		return
	}
	if m.Status == store.StatusPending {
		g.event(r.Context(), grp.ID, "member_pending", store.RoleOwner, m.ID, nil)
	} else {
		g.event(r.Context(), grp.ID, "member_joined", "", m.ID, nil)
	}
	g.s.log.Info("group member joined", "group_id", grp.ID, "member_id", m.ID, "status", m.Status,
		"client_type", m.ClientType, "ip", ipFrom(r))
	writeJSON(w, http.StatusCreated, map[string]any{
		"member_id": m.ID, "member_secret": secret, "role": m.Role, "status": m.Status,
	})
}

func (g *groupAPI) handleGetMe(w http.ResponseWriter, r *http.Request) {
	c, ok := g.authMember(w, r, true)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, viewMember(c.member))
}

func (g *groupAPI) handlePatchMe(w http.ResponseWriter, r *http.Request) {
	c, ok := g.authMember(w, r, false)
	if !ok {
		return
	}
	var req struct {
		EncryptedMemberProfile *string `json:"encrypted_member_profile"`
	}
	// A maximal 16 KiB sealed member profile is ~22 KiB as base64 (P2-01).
	if !readBody(w, r, memberBodyLimit, &req) {
		return
	}
	profile, rerr := decodeSealed("encrypted_member_profile", req.EncryptedMemberProfile, sealMember)
	if rerr != nil {
		rerr.write(w)
		return
	}
	err := g.s.store.UpdateMemberProfile(r.Context(), c.group.ID, c.member.ID, profile)
	if g.storeErr(w, err, c.group.ID) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// applyRemoval runs the post-commit side effects of a kick or leave: the
// member's Hub authentication and the routes of their tombstoned posts are
// dropped, then the events written in the same transaction are broadcast.
func (g *groupAPI) applyRemoval(gid, mid, reason string, rm *store.MemberRemoval) {
	g.gh.Revoke(gid, mid, reason)
	g.gh.DropPosts(gid, rm.DeletedPostIDs...)
	g.publish(rm.Events...)
}

func (g *groupAPI) handleLeave(w http.ResponseWriter, r *http.Request) {
	c, ok := g.authMember(w, r, true)
	if !ok {
		return
	}
	var req struct {
		DeletePosts bool `json:"delete_posts"`
	}
	if !readOptionalBody(w, r, smallBodyLimit, &req) {
		return
	}
	gid, mid := c.group.ID, c.member.ID
	// Status change, optional post tombstones and both events commit in ONE
	// transaction (2.9): a failed post deletion is a 5xx, never a 204.
	rm, err := g.s.store.LeaveGroup(r.Context(), gid, mid, req.DeletePosts, g.postLimits(), g.unix())
	if g.storeErr(w, err, gid) {
		return
	}
	g.applyRemoval(gid, mid, "left", rm)
	g.s.log.Info("group member left", "group_id", gid, "member_id", mid,
		"delete_posts", req.DeletePosts, "deleted_posts", len(rm.DeletedPostIDs))
	w.WriteHeader(http.StatusNoContent)
}

// ---- §9.3 invites ----

// inviteScope returns the invites the caller may manage: all ("") for the
// owner, their own when members may invite, otherwise 403 owner_only.
func inviteScope(w http.ResponseWriter, c *groupCaller) (createdBy string, ok bool) {
	switch {
	case c.isOwner():
		return "", true
	case c.group.AllowMemberInvite:
		return c.member.ID, true
	}
	writeError(w, http.StatusForbidden, errOwnerOnly, "")
	return "", false
}

func (g *groupAPI) handleListInvites(w http.ResponseWriter, r *http.Request) {
	c, ok := g.authMember(w, r, false)
	if !ok {
		return
	}
	createdBy, ok := inviteScope(w, c)
	if !ok {
		return
	}
	invs, err := g.s.store.ListInvites(r.Context(), c.group.ID, createdBy)
	if g.storeErr(w, err, c.group.ID) {
		return
	}
	out := make([]inviteView, 0, len(invs))
	for _, inv := range invs {
		out = append(out, inviteView{InviteID: inv.ID, CreatedBy: inv.CreatedBy, MaxUses: inv.MaxUses,
			UsedCount: inv.UsedCount, ExpireAt: inv.ExpireAt, Revoked: inv.Revoked, CreatedAt: inv.CreatedAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"invites": out})
}

func (g *groupAPI) handleCreateInvite(w http.ResponseWriter, r *http.Request) {
	c, ok := g.authMember(w, r, false)
	if !ok {
		return
	}
	if _, ok := inviteScope(w, c); !ok {
		return
	}
	var req struct {
		MaxUses    *int   `json:"max_uses"`
		TTLSeconds *int64 `json:"ttl_seconds"`
	}
	if !readOptionalBody(w, r, smallBodyLimit, &req) {
		return
	}
	maxUses, ttl := 0, int64(0)
	if req.MaxUses != nil {
		maxUses = *req.MaxUses
	}
	if req.TTLSeconds != nil {
		ttl = *req.TTLSeconds
	}
	if maxUses < 0 || maxUses > 10000 {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "max_uses must be 0 (unlimited) or 1..10000")
		return
	}
	if ttl != 0 && (ttl < minTTL || ttl > maxTTL) {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "ttl_seconds must be 0 or between 3600 and 2592000")
		return
	}
	now := g.unix()
	inv := &store.Invite{GroupID: c.group.ID, CreatedBy: c.member.ID, MaxUses: maxUses, CreatedAt: now}
	if ttl > 0 {
		exp := now + ttl
		inv.ExpireAt = &exp
	}
	var code string
	var err error
	for attempt := 0; ; attempt++ {
		inv.ID, code = randomAlnum(12), randomAlnum(16)
		inv.CodeHash = hashSecret(code)
		err = g.s.store.CreateInvite(r.Context(), inv, maxActiveInvites, now)
		if !errors.Is(err, store.ErrExists) || attempt >= 4 {
			break
		}
	}
	if g.storeErr(w, err, c.group.ID) {
		return
	}
	g.s.log.Info("group invite created", "group_id", c.group.ID, "invite_id", inv.ID, "max_uses", maxUses, "ttl", ttl)
	writeJSON(w, http.StatusCreated, map[string]any{
		"invite_id": inv.ID, "invite_code": code, "max_uses": maxUses, "expire_at": inv.ExpireAt, "created_at": now,
	})
}

func (g *groupAPI) handleRevokeInvite(w http.ResponseWriter, r *http.Request) {
	c, ok := g.authMember(w, r, false)
	if !ok {
		return
	}
	// Fast pre-check only; the store re-derives the scope inside its write
	// transaction (P0-06), so a revoked owner / disabled member invites lose
	// the right even if this check passed.
	if _, ok := inviteScope(w, c); !ok {
		return
	}
	iid := r.PathValue("iid")
	if !validShareID(iid) {
		writeError(w, http.StatusNotFound, errInviteNotFound, "")
		return
	}
	if err := g.s.store.RevokeInvite(r.Context(), c.group.ID, iid, store.AsMember(c.member.ID)); g.storeErr(w, err, c.group.ID) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- §9.4 member management ----

func (g *groupAPI) handleListMembers(w http.ResponseWriter, r *http.Request) {
	c, ok := g.authMember(w, r, false)
	if !ok {
		return
	}
	owner := c.isOwner()
	// Optional keyset paging (2.18): limit 1..1000 (default 200) and the
	// cursor (after_created_at, after_member_id) from a previous next_cursor.
	// A page is also cut once membersPageBytes of profile ciphertext is used,
	// so the response stays below 4 MiB even with maximal 16 KiB profiles
	// (~22 KiB as base64). The first member of a page always fits.
	limit, okLimit := queryInt(r, "limit", membersPageDefault, 1, membersPageMax)
	afterAt, okAt := queryInt(r, "after_created_at", 0, 0, 1<<63-1)
	afterMid := r.URL.Query().Get("after_member_id")
	_, hasAt := r.URL.Query()["after_created_at"]
	if !okLimit || !okAt || hasAt != (afterMid != "") || (afterMid != "" && !validShareID(afterMid)) {
		writeError(w, http.StatusBadRequest, errInvalidRequest,
			"limit must be 1..1000; after_created_at and after_member_id must be sent together")
		return
	}
	cur := store.MemberCursor{CreatedAt: afterAt, MemberID: afterMid}
	members, more, err := g.s.store.ListMembers(r.Context(), c.group.ID, owner, cur, int(limit))
	if g.storeErr(w, err, c.group.ID) {
		return
	}
	online := g.gh.OnlineMembers(c.group.ID)
	out := make([]memberView, 0, len(members))
	used := 0
	var last *store.Member
	for _, m := range members {
		v := viewMember(m)
		if len(out) > 0 && used+len(v.EncryptedProfile) > membersPageBytes {
			more = true
			break
		}
		seen, on := m.LastSeenAt, online[m.ID]
		v.LastSeenAt, v.Online = &seen, &on
		if owner {
			invite := m.InviteID
			v.InviteID = &invite
		}
		used += len(v.EncryptedProfile)
		out = append(out, v)
		last = m
	}
	resp := map[string]any{"members": out, "has_more": more}
	if more && last != nil {
		resp["next_cursor"] = map[string]any{"after_created_at": last.CreatedAt, "after_member_id": last.ID}
	}
	writeJSON(w, http.StatusOK, resp)
}

// pathMember reads {mid}; a malformed id is simply not found.
func pathMember(w http.ResponseWriter, r *http.Request) (string, bool) {
	mid := r.PathValue("mid")
	if !validShareID(mid) {
		writeError(w, http.StatusNotFound, errMemberNotFound, "")
		return "", false
	}
	return mid, true
}

func (g *groupAPI) handleApprove(w http.ResponseWriter, r *http.Request) {
	c, ok := g.authOwner(w, r)
	if !ok {
		return
	}
	mid, ok := pathMember(w, r)
	if !ok {
		return
	}
	if err := g.s.store.ApproveMember(r.Context(), c.group.ID, mid, store.AsOwner(c.member.ID), g.unix()); g.storeErr(w, err, c.group.ID) {
		return
	}
	g.event(r.Context(), c.group.ID, "member_joined", "", mid, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (g *groupAPI) handleReject(w http.ResponseWriter, r *http.Request) {
	c, ok := g.authOwner(w, r)
	if !ok {
		return
	}
	mid, ok := pathMember(w, r)
	if !ok {
		return
	}
	if err := g.s.store.RejectMember(r.Context(), c.group.ID, mid, store.AsOwner(c.member.ID)); g.storeErr(w, err, c.group.ID) {
		return
	}
	g.event(r.Context(), c.group.ID, "member_rejected", store.RoleOwner, mid, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (g *groupAPI) handleKick(w http.ResponseWriter, r *http.Request) {
	c, ok := g.authOwner(w, r)
	if !ok {
		return
	}
	mid, ok := pathMember(w, r)
	if !ok {
		return
	}
	deletePosts, ok1 := queryBool(r, "delete_posts")
	revokeInvite, ok2 := queryBool(r, "revoke_invite")
	if !ok1 || !ok2 {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "delete_posts and revoke_invite must be true or false")
		return
	}
	gid := c.group.ID
	if mid == c.member.ID {
		writeError(w, http.StatusConflict, errInvalidTarget, "the owner cannot kick themselves")
		return
	}
	// Owner re-check, status change, invite revoke, optional post tombstones
	// and the events commit in ONE transaction (P0-06, 2.9): a failed post
	// deletion is a 5xx, never a 204. Hub cleanup + broadcast run after commit.
	rm, err := g.s.store.KickMember(r.Context(), gid, mid, store.AsOwner(c.member.ID), revokeInvite, deletePosts,
		g.postLimits(), g.unix())
	if g.storeErr(w, err, gid) {
		return
	}
	g.applyRemoval(gid, mid, "kicked", rm)
	g.s.log.Info("group member kicked", "group_id", gid, "member_id", mid,
		"delete_posts", deletePosts, "revoke_invite", revokeInvite, "deleted_posts", len(rm.DeletedPostIDs))
	w.WriteHeader(http.StatusNoContent)
}

func (g *groupAPI) handleTransfer(w http.ResponseWriter, r *http.Request) {
	c, ok := g.authOwner(w, r)
	if !ok {
		return
	}
	var req struct {
		MemberID *string `json:"member_id"`
	}
	if !readBody(w, r, smallBodyLimit, &req) {
		return
	}
	if req.MemberID == nil || !validShareID(*req.MemberID) {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "member_id must be 12 [A-Za-z0-9] characters")
		return
	}
	gid, from, to := c.group.ID, c.member.ID, *req.MemberID
	if to == from {
		writeError(w, http.StatusConflict, errInvalidTarget, "")
		return
	}
	// Owner re-check, role swap and the owner_transferred event commit in
	// ONE transaction (P0-06, 2.10); the committed event is broadcast as is.
	ev, err := g.s.store.TransferOwner(r.Context(), gid, from, to, g.unix())
	if g.storeErr(w, err, gid) {
		return
	}
	g.gh.SetRole(gid, from, store.RoleMember)
	g.gh.SetRole(gid, to, store.RoleOwner)
	g.publish(ev)
	g.s.log.Info("group owner transferred", "group_id", gid, "from", from, "to", to)
	w.WriteHeader(http.StatusNoContent)
}
