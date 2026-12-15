package api

// WebSocket group frames on /v1/ws (GROUPS_PROTOCOL.md §10). Group
// challenge answers reuse the dc115-v1 challenge_result frame (handleResult
// → Hub.Deliver), whose code may now also be "clock_skew".
//
// group_auth / group_register / group_unregister share their own token
// bucket (ss.groupLimit), separate from register/unregister. Never log
// member_secret or encrypted payloads.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"

	"github.com/coder/websocket"

	"github.com/Bespertrijun/drivecat-115-relay/internal/hub"
	"github.com/Bespertrijun/drivecat-115-relay/internal/store"
)

const (
	groupFrameBurst       = 20
	groupFramePerSec      = 2.0
	maxGroupsPerFrame     = 50
	maxGroupPostsPerFrame = 2000
)

type groupAuthAccepted struct {
	GroupID        string `json:"group_id"`
	MemberID       string `json:"member_id"`
	Role           string `json:"role"`
	PostsVer       int64  `json:"posts_ver"`
	ProfileVersion int64  `json:"profile_version"`
	LastEventID    int64  `json:"last_event_id"`
}

type groupRejected struct {
	GroupID string `json:"group_id"`
	PostID  string `json:"post_id,omitempty"`
	Reason  string `json:"reason"`
}

type groupPostRef struct {
	GroupID string `json:"group_id"`
	PostID  string `json:"post_id"`
}

// handleGroupFrame handles the group frame types; it returns false for
// any other type so the caller can fall through.
func (ss *wsSession) handleGroupFrame(ctx context.Context, typ string, f map[string]json.RawMessage) bool {
	switch typ {
	case "group_auth", "group_register", "group_unregister":
	case "group_cmd_result":
		ss.handleGroupCmdResult(f)
		return true
	default:
		return false
	}
	if ok, _ := ss.groupLimit.Allow(); !ok {
		ss.log.Warn("group frame rate limit exceeded")
		ss.kill(websocket.StatusPolicyViolation, "group frame rate limit exceeded")
		return true
	}
	switch typ {
	case "group_auth":
		ss.handleGroupAuth(ctx, f["groups"])
	case "group_register":
		ss.handleGroupRegister(ctx, f["groups"])
	case "group_unregister":
		ss.handleGroupUnregister(f["groups"])
	}
	return true
}

// groupEntries decodes the "groups" array of a group frame. More than
// maxGroupsPerFrame entries closes the connection with 1008.
func (ss *wsSession) groupEntries(raw json.RawMessage, typ string) ([]map[string]json.RawMessage, bool) {
	var list []json.RawMessage
	if err := json.Unmarshal(raw, &list); err != nil || list == nil {
		ss.log.Debug("ignoring group frame without groups array", "type", typ)
		return nil, false
	}
	if len(list) > maxGroupsPerFrame {
		ss.log.Warn("group frame over the per-frame group limit", "type", typ, "entries", len(list))
		ss.kill(websocket.StatusPolicyViolation, "more than 50 groups in one frame")
		return nil, false
	}
	out := make([]map[string]json.RawMessage, 0, len(list))
	for _, e := range list {
		var m map[string]json.RawMessage
		if json.Unmarshal(e, &m) == nil && m != nil {
			out = append(out, m)
		}
	}
	return out, true
}

// dbFailed closes the connection after a transient database error instead
// of answering "rejected" (the plugin would wrongly drop its groups).
func (ss *wsSession) dbFailed(ctx context.Context, what string, err error) {
	if ctx.Err() == nil {
		ss.log.Error(what+": database error", "err", err)
		ss.kill(websocket.StatusInternalError, "temporary server error")
	}
}

// ---- group_auth ----

func (ss *wsSession) handleGroupAuth(ctx context.Context, raw json.RawMessage) {
	entries, ok := ss.groupEntries(raw, "group_auth")
	if !ok {
		return
	}
	ack := struct {
		Type     string              `json:"type"`
		Accepted []groupAuthAccepted `json:"accepted"`
		Rejected []groupRejected     `json:"rejected"`
	}{Type: "group_auth_ack", Accepted: []groupAuthAccepted{}, Rejected: []groupRejected{}}
	seen := make(map[string]bool, len(entries))
	for _, ent := range entries {
		// Malformed ids are skipped silently (never echoed back), as in register.
		gid, ok := rawString(ent["group_id"])
		if !ok || !validShareID(gid) || seen[gid] {
			continue
		}
		seen[gid] = true
		secret, _ := rawString(ent["member_secret"])
		acc, reason, err := ss.authGroup(ctx, gid, secret)
		if err != nil {
			ss.dbFailed(ctx, "group_auth", err)
			return
		}
		if reason != "" {
			ack.Rejected = append(ack.Rejected, groupRejected{GroupID: gid, Reason: reason})
		} else {
			ack.Accepted = append(ack.Accepted, *acc)
		}
	}
	ss.log.Info("group_auth", "accepted", len(ack.Accepted), "rejected", len(ack.Rejected))
	for _, f := range splitGroupAck(ack.Type, ack.Accepted, ack.Rejected) {
		ss.send(f)
	}
}

// maxAckFrameBytes bounds one serialized group_auth_ack / group_register_ack
// frame, well below the clients' 64 KiB receive limit (2.4).
const maxAckFrameBytes = 60 << 10

// groupAckFrame is one frame of a possibly split ack. Every frame but the
// last carries more = true; the last omits it (identical to the unsplit
// dc115-group-v1 shape when everything fits in one frame).
type groupAckFrame struct {
	Type     string            `json:"type"`
	Accepted []json.RawMessage `json:"accepted"`
	Rejected []json.RawMessage `json:"rejected"`
	More     bool              `json:"more,omitempty"`
}

// splitGroupAck packs accepted then rejected entries greedily into frames
// whose serialized size stays <= maxAckFrameBytes (2.4). A frame always
// holds at least one entry, and entries are small (< 1 KiB), so the bound
// holds for any legal batch.
func splitGroupAck[A, R any](typ string, accepted []A, rejected []R) []groupAckFrame {
	fresh := func() groupAckFrame {
		return groupAckFrame{Type: typ, Accepted: []json.RawMessage{}, Rejected: []json.RawMessage{}}
	}
	envelope := fresh()
	envelope.More = true
	base := len(mustMarshal(envelope)) // worst-case envelope, "more":true included
	var frames []groupAckFrame
	cur, size := fresh(), base
	add := func(v any, rejected bool) {
		e := json.RawMessage(mustMarshal(v))
		need := len(e) + 1 // element plus separating comma
		if size+need > maxAckFrameBytes && len(cur.Accepted)+len(cur.Rejected) > 0 {
			cur.More = true
			frames = append(frames, cur)
			cur, size = fresh(), base
		}
		if rejected {
			cur.Rejected = append(cur.Rejected, e)
		} else {
			cur.Accepted = append(cur.Accepted, e)
		}
		size += need
	}
	for _, a := range accepted {
		add(a, false)
	}
	for _, r := range rejected {
		add(r, true)
	}
	return append(frames, cur)
}

// maxAuthRetries bounds how often authGroup re-reads the database after the
// Hub reported a revocation that raced with the check (P0-06).
const maxAuthRetries = 3

// authAttemptHook, when set, replaces authGroupAt as the single attempt that
// authGroup repeats. Tests only: it simulates a revocation racing every
// attempt so the retry_later answer can be exercised (2.3).
var authAttemptHook atomic.Pointer[func(*wsSession, context.Context, string, string, uint64) (*groupAuthAccepted, string, error)]

// authGroup verifies one (group_id, member_secret) pair. It returns the
// accepted entry, or a §10.2 reject reason, or a database error.
//
// The Hub's revocation generation is snapshotted BEFORE the database check
// and the attach goes through AuthAt: a kick / leave / transfer / dissolve
// that commits (and calls Revoke / SetRole) in between makes the attach fail
// with ErrAuthStale, and the check is simply repeated, so the answer
// reflects the member's current status instead of re-attaching a revoked
// membership (P0-06).
func (ss *wsSession) authGroup(ctx context.Context, gid, secret string) (*groupAuthAccepted, string, error) {
	try := (*wsSession).authGroupAt
	if h := authAttemptHook.Load(); h != nil {
		try = *h
	}
	for attempt := 0; ; attempt++ {
		acc, reason, err := try(ss, ctx, gid, secret, ss.s.groups.gh.AuthGen())
		if !errors.Is(err, hub.ErrAuthStale) {
			return acc, reason, err
		}
		if attempt+1 >= maxAuthRetries {
			// Revocations keep racing this connection: refuse rather than
			// guess, with the TEMPORARY reason retry_later so the client keeps
			// its credential and backs off instead of disabling the group
			// (§10.2, 2.3).
			ss.log.Info("group_auth raced with repeated revocations", "group_id", gid)
			return nil, "retry_later", nil
		}
	}
}

// authGroupAt is one attempt of authGroup with the revocation generation gen
// taken before its database reads. It returns hub.ErrAuthStale when a
// revocation committed meanwhile.
func (ss *wsSession) authGroupAt(ctx context.Context, gid, secret string, gen uint64) (*groupAuthAccepted, string, error) {
	ga := ss.s.groups
	key := gid + "|" + ss.conn.IP()
	if blocked, _ := ga.authFails.Blocked(key); blocked {
		// (gid, IP) auth lockout: TEMPORARY rate_limited, never not_found,
		// so a legitimate member reconnecting from a locked-out address keeps
		// its credential and retries after backing off (§10.2, 2.3).
		return nil, "rate_limited", nil
	}
	grp, err := ss.s.store.GetGroup(ctx, gid, ss.s.now().Unix())
	switch {
	case errors.Is(err, store.ErrGroupDissolved):
		return nil, "dissolved", nil
	case errors.Is(err, store.ErrGroupNotFound):
		return nil, "not_found", nil
	case err != nil:
		return nil, "", err
	}
	var m *store.Member
	if secret != "" && len(secret) <= maxSecretHeader {
		m, err = ss.s.store.MemberBySecret(ctx, gid, hashSecret(secret))
		if err != nil && !errors.Is(err, store.ErrMemberNotFound) {
			return nil, "", err
		}
	}
	if m == nil {
		// A wrong credential is reported like a missing group (§10.2).
		ga.authFails.Add(key)
		ss.log.Info("invalid group credential on websocket", "group_id", gid)
		return nil, "not_found", nil
	}
	switch m.Status {
	case store.StatusActive:
	case store.StatusPending, store.StatusKicked, store.StatusLeft, store.StatusRejected:
		return nil, m.Status, nil
	default:
		return nil, "not_found", nil
	}
	if m.ClientType != store.ClientPlugin {
		return nil, "not_plugin", nil
	}
	last, err := ss.s.store.LastEventID(ctx, gid)
	if err != nil {
		return nil, "", err
	}
	if err := ga.gh.AuthAt(ss.conn, gid, m.ID, m.Role, gen); err != nil {
		switch {
		case errors.Is(err, hub.ErrAuthStale):
			return nil, "", err // revoked meanwhile: authGroup re-checks the database
		case errors.Is(err, hub.ErrTooManyGroups):
			return nil, "too_many_groups", nil
		}
		return nil, "not_found", nil // connection is closing (ErrProviderGone)
	}
	ga.touch(ctx, m)
	return &groupAuthAccepted{GroupID: gid, MemberID: m.ID, Role: m.Role, PostsVer: grp.PostsVer,
		ProfileVersion: grp.ProfileVersion, LastEventID: last}, "", nil
}

// ---- group_register ----

func (ss *wsSession) handleGroupRegister(ctx context.Context, raw json.RawMessage) {
	entries, ok := ss.groupEntries(raw, "group_register")
	if !ok {
		return
	}
	gh := ss.s.groups.gh
	ack := struct {
		Type     string          `json:"type"`
		Accepted []groupPostRef  `json:"accepted"`
		Rejected []groupRejected `json:"rejected"`
	}{Type: "group_register_ack", Accepted: []groupPostRef{}, Rejected: []groupRejected{}}
	reject := func(gid, pid, reason string) {
		ack.Rejected = append(ack.Rejected, groupRejected{GroupID: gid, PostID: pid, Reason: reason})
	}
	total := 0
	for _, ent := range entries {
		gid, ok := rawString(ent["group_id"])
		if !ok || !validShareID(gid) {
			continue
		}
		var posts []json.RawMessage
		if json.Unmarshal(ent["posts"], &posts) != nil {
			continue
		}
		if total += len(posts); total > maxGroupPostsPerFrame {
			ss.log.Warn("group_register frame over the per-frame post limit", "posts", total)
			ss.kill(websocket.StatusPolicyViolation, "more than 2000 posts in one group_register frame")
			return
		}
		_, _, authed := gh.Membership(ss.conn, gid)
		for _, praw := range posts {
			var p map[string]json.RawMessage
			if json.Unmarshal(praw, &p) != nil || p == nil {
				continue
			}
			pid, ok := rawString(p["post_id"])
			if !ok || !validShareID(pid) {
				continue
			}
			if !authed {
				reject(gid, pid, "not_authed")
				continue
			}
			var rev int64
			itemsText, okItems := rawString(p["items"])
			items, okSet := hub.ParseItemSet(itemsText)
			if json.Unmarshal(p["revision"], &rev) != nil || rev < 1 || !okItems || !okSet {
				reject(gid, pid, "bad_items")
				continue
			}
			post, err := ss.s.store.GetPost(ctx, gid, pid, "", false)
			if errors.Is(err, store.ErrPostNotFound) {
				reject(gid, pid, "not_found")
				continue
			}
			if err != nil {
				ss.dbFailed(ctx, "group_register", err)
				return
			}
			if post.Revision != rev {
				reject(gid, pid, "stale_revision")
				continue
			}
			if reason := gh.Register(ss.conn, gid, pid, rev, items); reason != "" {
				reject(gid, pid, reason)
				continue
			}
			ack.Accepted = append(ack.Accepted, groupPostRef{GroupID: gid, PostID: pid})
		}
	}
	ss.log.Info("group_register", "accepted", len(ack.Accepted), "rejected", len(ack.Rejected))
	// Up to 2000 rejections (~71 KiB) would exceed the clients' 64 KiB
	// receive limit in one frame: split by serialized size (2.4).
	for _, f := range splitGroupAck(ack.Type, ack.Accepted, ack.Rejected) {
		ss.send(f)
	}
}

// ---- group_unregister ----

func (ss *wsSession) handleGroupUnregister(raw json.RawMessage) {
	entries, ok := ss.groupEntries(raw, "group_unregister")
	if !ok {
		return
	}
	gh := ss.s.groups.gh
	for _, ent := range entries {
		gid, ok := rawString(ent["group_id"])
		if !ok || !validShareID(gid) {
			continue
		}
		rawIDs, present := ent["post_ids"]
		if !present || string(bytes.TrimSpace(rawIDs)) == "null" {
			// No post_ids: release the whole group and drop its authentication.
			gh.Unregister(ss.conn, gid, nil, true)
			continue
		}
		var list []json.RawMessage
		if json.Unmarshal(rawIDs, &list) != nil {
			continue
		}
		ids := make([]string, 0, len(list))
		for _, e := range list {
			if id, ok := rawString(e); ok && validShareID(id) {
				ids = append(ids, id)
			}
		}
		gh.Unregister(ss.conn, gid, ids, false)
	}
	ss.log.Debug("group_unregister", "groups", len(entries))
}

// ---- group_cmd_result ----

func (ss *wsSession) handleGroupCmdResult(f map[string]json.RawMessage) {
	reqID, ok := rawString(f["req_id"])
	if !ok {
		ss.log.Debug("ignoring group_cmd_result without req_id")
		return
	}
	reply, ok := rawString(f["encrypted_reply"])
	if !ok {
		ss.log.Debug("ignoring group_cmd_result without encrypted_reply")
		return
	}
	if _, rerr := decodeSealed("encrypted_reply", &reply, sealReply); rerr != nil {
		ss.log.Debug("ignoring malformed group_cmd_result", "len", len(reply))
		return
	}
	if !ss.s.groups.gh.DeliverCmd(ss.conn, reqID, reply) {
		ss.log.Debug("ignoring group_cmd_result for unknown req_id")
	}
}
