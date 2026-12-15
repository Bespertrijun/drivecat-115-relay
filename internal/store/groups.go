package store

// Groups (GROUPS_PROTOCOL.md §9): schema, groups, members and invites.
// Posts, events and bind codes live in group_posts.go.
//
// Every multi-statement change runs in one transaction; the DSN uses
// _txlock=immediate, so BeginTx takes the write lock up front and checks such
// as "pending < MAX_PENDING_PER_GROUP" cannot race with another writer.

import (
	"context"
	"database/sql"
	"errors"
)

// Group errors. The API layer maps them to GROUPS_PROTOCOL.md §11 codes.
var (
	ErrGroupNotFound    = errors.New("group not found")
	ErrGroupDissolved   = errors.New("group dissolved")
	ErrMemberNotFound   = errors.New("member not found")
	ErrInviteNotFound   = errors.New("invite not found")
	ErrInvalidInvite    = errors.New("invalid invite")
	ErrTooManyPending   = errors.New("too many pending members")
	ErrTooManyInvites   = errors.New("too many active invites")
	ErrNotPending       = errors.New("member is not pending")
	ErrInvalidTarget    = errors.New("invalid target member")
	ErrNotOwner         = errors.New("caller is no longer the owner")
	ErrOwnerCannotLeave = errors.New("owner cannot leave")
	ErrVersionConflict  = errors.New("version conflict")
)

// Member roles, statuses and client types.
const (
	RoleOwner  = "owner"
	RoleMember = "member"

	StatusPending  = "pending"
	StatusActive   = "active"
	StatusKicked   = "kicked"
	StatusLeft     = "left"
	StatusRejected = "rejected"

	ClientPlugin = "plugin"
	ClientWeb    = "web"
)

const groupSchema = `
CREATE TABLE IF NOT EXISTS relay_meta (
    key   TEXT PRIMARY KEY,
    value BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS groups (
    group_id            TEXT PRIMARY KEY,
    owner_member_id     TEXT NOT NULL,
    encrypted_profile   BLOB NOT NULL,
    profile_version     INTEGER NOT NULL DEFAULT 1,
    require_approval    INTEGER NOT NULL DEFAULT 0,
    allow_member_invite INTEGER NOT NULL DEFAULT 0,
    max_posts           INTEGER NOT NULL DEFAULT 500,
    next_post_seq       INTEGER NOT NULL DEFAULT 1,
    posts_ver           INTEGER NOT NULL DEFAULT 0,
    tomb_gc_ver         INTEGER NOT NULL DEFAULT 0, -- highest change_ver among GC'd post tombstones
    events_trim_id      INTEGER NOT NULL DEFAULT 0, -- highest event_id trimmed by the 1000-event cap
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS group_tombstones (
    group_id   TEXT PRIMARY KEY,
    deleted_at INTEGER NOT NULL,
    expire_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_gtomb_expire ON group_tombstones(expire_at);
CREATE TABLE IF NOT EXISTS group_members (
    group_id          TEXT NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
    member_id         TEXT NOT NULL,
    secret_hash       TEXT NOT NULL,
    role              TEXT NOT NULL,
    status            TEXT NOT NULL,
    client_type       TEXT NOT NULL,
    invite_id         TEXT NOT NULL DEFAULT '',
    encrypted_profile BLOB NOT NULL,
    created_at        INTEGER NOT NULL,
    approved_at       INTEGER NOT NULL DEFAULT 0,
    last_seen_at      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (group_id, member_id),
    UNIQUE (group_id, secret_hash)
);
CREATE INDEX IF NOT EXISTS idx_gmembers_status ON group_members(group_id, status);
CREATE TABLE IF NOT EXISTS group_invites (
    invite_id  TEXT PRIMARY KEY,
    group_id   TEXT NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
    code_hash  TEXT NOT NULL,
    created_by TEXT NOT NULL,
    max_uses   INTEGER NOT NULL DEFAULT 0,
    used_count INTEGER NOT NULL DEFAULT 0,
    expire_at  INTEGER,
    revoked    INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    UNIQUE (group_id, code_hash)
);
CREATE INDEX IF NOT EXISTS idx_ginvites_group ON group_invites(group_id, created_at);
CREATE TABLE IF NOT EXISTS group_posts (
    group_id           TEXT NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
    post_id            TEXT NOT NULL,
    seq                INTEGER NOT NULL,
    author_member_id   TEXT NOT NULL,
    revision           INTEGER NOT NULL,
    change_ver         INTEGER NOT NULL,
    encrypted_card     BLOB NOT NULL,
    encrypted_manifest BLOB NOT NULL,
    manifest_size      INTEGER NOT NULL,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL,
    PRIMARY KEY (group_id, post_id),
    UNIQUE (group_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_gposts_ver ON group_posts(group_id, change_ver);
CREATE INDEX IF NOT EXISTS idx_gposts_age ON group_posts(group_id, updated_at, seq);
CREATE INDEX IF NOT EXISTS idx_gposts_author ON group_posts(group_id, author_member_id);
CREATE TABLE IF NOT EXISTS group_post_tombstones (
    group_id   TEXT NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
    post_id    TEXT NOT NULL,
    change_ver INTEGER NOT NULL,
    deleted_at INTEGER NOT NULL,
    expire_at  INTEGER NOT NULL,
    PRIMARY KEY (group_id, post_id)
);
CREATE INDEX IF NOT EXISTS idx_gptomb_ver ON group_post_tombstones(group_id, change_ver);
CREATE INDEX IF NOT EXISTS idx_gptomb_expire ON group_post_tombstones(expire_at);
CREATE TABLE IF NOT EXISTS group_post_reports (
    group_id      TEXT NOT NULL,
    post_id       TEXT NOT NULL,
    member_id     TEXT NOT NULL,
    post_revision INTEGER NOT NULL,
    created_at    INTEGER NOT NULL,
    PRIMARY KEY (group_id, post_id, member_id),
    FOREIGN KEY (group_id, post_id) REFERENCES group_posts(group_id, post_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS group_bind_requests (
    group_id       TEXT NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
    member_id      TEXT NOT NULL,
    encrypted_bind BLOB NOT NULL,
    expire_at      INTEGER NOT NULL,
    created_at     INTEGER NOT NULL,
    PRIMARY KEY (group_id, member_id)
);
CREATE INDEX IF NOT EXISTS idx_gbind_expire ON group_bind_requests(expire_at);
CREATE TABLE IF NOT EXISTS group_events (
    event_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id    TEXT NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
    event_type  TEXT NOT NULL,
    target_role TEXT NOT NULL DEFAULT '',
    ref_id      TEXT NOT NULL DEFAULT '',
    meta_json   TEXT NOT NULL DEFAULT '{}',
    created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_gevents_group ON group_events(group_id, event_id);
`

func applyGroupSchema(db *sql.DB) error {
	_, err := db.Exec(groupSchema)
	return err
}

// Group is one row of the groups table.
type Group struct {
	ID                string
	OwnerMemberID     string
	EncryptedProfile  []byte
	ProfileVersion    int64
	RequireApproval   bool
	AllowMemberInvite bool
	MaxPosts          int
	NextPostSeq       int64
	PostsVer          int64
	TombGCVer         int64
	CreatedAt         int64
	UpdatedAt         int64
}

// Member is one row of group_members. ApprovedAt / LastSeenAt are 0 when unset.
type Member struct {
	GroupID          string
	ID               string
	SecretHash       string // hex SHA-256 of member_secret
	Role             string
	Status           string
	ClientType       string
	InviteID         string // "" for the creator
	EncryptedProfile []byte
	CreatedAt        int64
	ApprovedAt       int64
	LastSeenAt       int64
}

// Invite is one row of group_invites. MaxUses 0 = unlimited; ExpireAt nil = never.
type Invite struct {
	ID        string
	GroupID   string
	CodeHash  string
	CreatedBy string
	MaxUses   int
	UsedCount int
	ExpireAt  *int64
	Revoked   bool
	CreatedAt int64
}

type rowScanner interface{ Scan(dest ...any) error }

const groupCols = "group_id, owner_member_id, encrypted_profile, profile_version, require_approval, " +
	"allow_member_invite, max_posts, next_post_seq, posts_ver, tomb_gc_ver, created_at, updated_at"

func scanGroup(r rowScanner) (*Group, error) {
	var g Group
	var approval, invite int
	if err := r.Scan(&g.ID, &g.OwnerMemberID, &g.EncryptedProfile, &g.ProfileVersion, &approval, &invite,
		&g.MaxPosts, &g.NextPostSeq, &g.PostsVer, &g.TombGCVer, &g.CreatedAt, &g.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrGroupNotFound
		}
		return nil, err
	}
	g.RequireApproval, g.AllowMemberInvite = approval != 0, invite != 0
	return &g, nil
}

const memberCols = "group_id, member_id, secret_hash, role, status, client_type, invite_id, " +
	"encrypted_profile, created_at, approved_at, last_seen_at"

func scanMember(r rowScanner) (*Member, error) {
	var m Member
	if err := r.Scan(&m.GroupID, &m.ID, &m.SecretHash, &m.Role, &m.Status, &m.ClientType, &m.InviteID,
		&m.EncryptedProfile, &m.CreatedAt, &m.ApprovedAt, &m.LastSeenAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrMemberNotFound
		}
		return nil, err
	}
	return &m, nil
}

// insertMember inserts m; any key collision (member_id or secret hash) → ErrExists.
func insertMember(ctx context.Context, tx *sql.Tx, m *Member) error {
	res, err := tx.ExecContext(ctx, "INSERT INTO group_members ("+memberCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "+
		"ON CONFLICT DO NOTHING", m.GroupID, m.ID, m.SecretHash, m.Role, m.Status, m.ClientType, m.InviteID,
		m.EncryptedProfile, m.CreatedAt, m.ApprovedAt, m.LastSeenAt)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrExists
	}
	return nil
}

// ---- relay_meta ----

// MetaGetOrCreate returns relay_meta[key], storing gen() first if it is
// missing. Concurrent callers all end up with the same stored value.
func (s *Store) MetaGetOrCreate(ctx context.Context, key string, gen func() ([]byte, error)) ([]byte, error) {
	var v []byte
	err := s.db.QueryRowContext(ctx, "SELECT value FROM relay_meta WHERE key = ?", key).Scan(&v)
	if err == nil {
		return v, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	fresh, err := gen()
	if err != nil {
		return nil, err
	}
	if _, err := s.db.ExecContext(ctx,
		"INSERT INTO relay_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO NOTHING", key, fresh); err != nil {
		return nil, err
	}
	err = s.db.QueryRowContext(ctx, "SELECT value FROM relay_meta WHERE key = ?", key).Scan(&v)
	return v, err
}

// ---- groups ----

// CreateGroup inserts the group and its owner. An id that is taken, or still
// held by a dissolved group's tombstone, yields ErrExists.
func (s *Store) CreateGroup(ctx context.Context, g *Group, owner *Member) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	var one int
	err = tx.QueryRowContext(ctx, "SELECT 1 FROM group_tombstones WHERE group_id = ?", g.ID).Scan(&one)
	if err == nil {
		return ErrExists
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	res, err := tx.ExecContext(ctx, "INSERT INTO groups ("+groupCols+") VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0, 0, ?, ?) "+
		"ON CONFLICT(group_id) DO NOTHING", g.ID, owner.ID, g.EncryptedProfile, g.ProfileVersion,
		boolInt(g.RequireApproval), boolInt(g.AllowMemberInvite), g.MaxPosts, g.CreatedAt, g.UpdatedAt)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrExists
	}
	owner.GroupID, owner.Role, owner.Status = g.ID, RoleOwner, StatusActive
	if err := insertMember(ctx, tx, owner); err != nil {
		return err
	}
	g.OwnerMemberID, g.NextPostSeq = owner.ID, 1
	return tx.Commit()
}

// GetGroup returns the group, ErrGroupDissolved while a live tombstone
// exists, or ErrGroupNotFound.
func (s *Store) GetGroup(ctx context.Context, id string, now int64) (*Group, error) {
	g, err := scanGroup(s.db.QueryRowContext(ctx, "SELECT "+groupCols+" FROM groups WHERE group_id = ?", id))
	if !errors.Is(err, ErrGroupNotFound) {
		return g, err
	}
	var one int
	err = s.db.QueryRowContext(ctx, "SELECT 1 FROM group_tombstones WHERE group_id = ? AND expire_at > ?", id, now).Scan(&one)
	switch {
	case err == nil:
		return nil, ErrGroupDissolved
	case errors.Is(err, sql.ErrNoRows):
		return nil, ErrGroupNotFound
	default:
		return nil, err
	}
}

// GroupUpdate lists the optional PATCH /v1/groups/{gid} fields. When
// EncryptedProfile is set, ProfileVersion must be the current version + 1.
type GroupUpdate struct {
	EncryptedProfile  []byte
	ProfileVersion    int64
	RequireApproval   *bool
	AllowMemberInvite *bool
	MaxPosts          *int
}

// UpdateGroup applies u atomically and returns the updated group. actor
// must still be the active owner inside the transaction.
func (s *Store) UpdateGroup(ctx context.Context, id string, u GroupUpdate, actor Actor, now int64) (*Group, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	actor.Owner = true
	if _, err := requireActor(ctx, tx, id, actor); err != nil {
		return nil, err
	}
	g, err := scanGroup(tx.QueryRowContext(ctx, "SELECT "+groupCols+" FROM groups WHERE group_id = ?", id))
	if err != nil {
		return nil, err
	}
	if u.EncryptedProfile != nil {
		if u.ProfileVersion != g.ProfileVersion+1 {
			return nil, ErrVersionConflict
		}
		g.EncryptedProfile, g.ProfileVersion = u.EncryptedProfile, u.ProfileVersion
	}
	if u.RequireApproval != nil {
		g.RequireApproval = *u.RequireApproval
	}
	if u.AllowMemberInvite != nil {
		g.AllowMemberInvite = *u.AllowMemberInvite
	}
	if u.MaxPosts != nil {
		g.MaxPosts = *u.MaxPosts
	}
	g.UpdatedAt = now
	if _, err := tx.ExecContext(ctx, `UPDATE groups SET encrypted_profile = ?, profile_version = ?,
		require_approval = ?, allow_member_invite = ?, max_posts = ?, updated_at = ? WHERE group_id = ?`,
		g.EncryptedProfile, g.ProfileVersion, boolInt(g.RequireApproval), boolInt(g.AllowMemberInvite),
		g.MaxPosts, now, id); err != nil {
		return nil, err
	}
	return g, tx.Commit()
}

// DissolveGroup deletes the group (cascading to all its rows) and writes a
// tombstone kept until expireAt. actor must still be the active owner
// inside the transaction.
func (s *Store) DissolveGroup(ctx context.Context, id string, actor Actor, now, expireAt int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	actor.Owner = true
	if _, err := requireActor(ctx, tx, id, actor); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, "DELETE FROM groups WHERE group_id = ? AND owner_member_id = ?", id, actor.MemberID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrGroupNotFound
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO group_tombstones (group_id, deleted_at, expire_at) VALUES (?, ?, ?)
		ON CONFLICT(group_id) DO UPDATE SET deleted_at = excluded.deleted_at, expire_at = excluded.expire_at`,
		id, now, expireAt); err != nil {
		return err
	}
	return tx.Commit()
}

// ---- members ----

// MemberBySecret looks a member up by (group_id, SHA-256(member_secret)).
func (s *Store) MemberBySecret(ctx context.Context, gid, secretHash string) (*Member, error) {
	return scanMember(s.db.QueryRowContext(ctx,
		"SELECT "+memberCols+" FROM group_members WHERE group_id = ? AND secret_hash = ?", gid, secretHash))
}

// GetMember returns one member in any status.
func (s *Store) GetMember(ctx context.Context, gid, mid string) (*Member, error) {
	return scanMember(s.db.QueryRowContext(ctx,
		"SELECT "+memberCols+" FROM group_members WHERE group_id = ? AND member_id = ?", gid, mid))
}

// MemberCursor is the keyset position of GET …/members paging: the last
// returned (created_at, member_id). The zero value starts from the oldest.
type MemberCursor struct {
	CreatedAt int64
	MemberID  string
}

// ListMembers returns up to limit active members (plus pending ones when
// withPending) after cur, oldest first (created_at, member_id), and whether
// more follow (2.18).
func (s *Store) ListMembers(ctx context.Context, gid string, withPending bool, cur MemberCursor, limit int) ([]*Member, bool, error) {
	q := "SELECT " + memberCols + " FROM group_members WHERE group_id = ? AND status IN ('active'"
	if withPending {
		q += ", 'pending'"
	}
	q += ") AND (created_at > ? OR (created_at = ? AND member_id > ?)) ORDER BY created_at, member_id LIMIT ?"
	rows, err := s.db.QueryContext(ctx, q, gid, cur.CreatedAt, cur.CreatedAt, cur.MemberID, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out []*Member
	for rows.Next() {
		m, err := scanMember(rows)
		if err != nil {
			return nil, false, err
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	more := len(out) > limit
	if more {
		out = out[:limit]
	}
	return out, more, nil
}

// MemberCounts returns the number of active and pending members.
func (s *Store) MemberCounts(ctx context.Context, gid string) (active, pending int, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(status = 'active'), 0), COALESCE(SUM(status = 'pending'), 0)
		FROM group_members WHERE group_id = ?`, gid).Scan(&active, &pending)
	return active, pending, err
}

// TouchMember refreshes last_seen_at at most once per minute.
func (s *Store) TouchMember(ctx context.Context, gid, mid string, now int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE group_members SET last_seen_at = ?
		WHERE group_id = ? AND member_id = ? AND last_seen_at <= ?`, now, gid, mid, now-60)
	return err
}

// UpdateMemberProfile replaces member mid's encrypted profile. The API
// authenticates before reading the request body, so in one write transaction
// it first re-verifies that mid is still an active member of a live group
// (P0-06): a kick, leave or dissolve committed while the body was being read
// yields ErrActorInactive / ErrGroupDissolved and nothing is written. The
// UPDATE itself is also conditioned on status = 'active' and must touch
// exactly one row.
func (s *Store) UpdateMemberProfile(ctx context.Context, gid, mid string, enc []byte) error {
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		if _, err := requireActor(ctx, tx, gid, AsMember(mid)); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE group_members SET encrypted_profile = ?
			WHERE group_id = ? AND member_id = ? AND status = 'active'`, enc, gid, mid)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return ErrActorInactive
		}
		return nil
	})
}

// JoinGroup admits m with the invite whose code hashes to codeHash. In one
// transaction it checks the pending cap (when approval is required), reserves
// an invite use atomically and inserts the member; any failure rolls the
// reservation back. m.Status / InviteID / Role are filled in.
func (s *Store) JoinGroup(ctx context.Context, codeHash string, m *Member, maxPending int, now int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	var approval int
	err = tx.QueryRowContext(ctx, "SELECT require_approval FROM groups WHERE group_id = ?", m.GroupID).Scan(&approval)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrGroupNotFound
	}
	if err != nil {
		return err
	}
	m.Role, m.Status, m.ApprovedAt = RoleMember, StatusActive, now
	if approval != 0 {
		var pending int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM group_members WHERE group_id = ? AND status = 'pending'",
			m.GroupID).Scan(&pending); err != nil {
			return err
		}
		if pending >= maxPending {
			return ErrTooManyPending
		}
		m.Status, m.ApprovedAt = StatusPending, 0
	}
	err = tx.QueryRowContext(ctx, `UPDATE group_invites SET used_count = used_count + 1
		WHERE group_id = ? AND code_hash = ? AND revoked = 0
		  AND (max_uses = 0 OR used_count < max_uses) AND (expire_at IS NULL OR expire_at > ?)
		RETURNING invite_id`, m.GroupID, codeHash, now).Scan(&m.InviteID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrInvalidInvite
	}
	if err != nil {
		return err
	}
	m.CreatedAt, m.LastSeenAt = now, now
	if err := insertMember(ctx, tx, m); err != nil {
		return err
	}
	return tx.Commit()
}

// ApproveMember activates a pending member (the invite use is already
// counted). actor must still be the active owner inside the transaction.
func (s *Store) ApproveMember(ctx context.Context, gid, mid string, actor Actor, now int64) error {
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		actor.Owner = true
		if _, err := requireActor(ctx, tx, gid, actor); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE group_members SET status = 'active', approved_at = ?
			WHERE group_id = ? AND member_id = ? AND status = 'pending'`, now, gid, mid)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return notPendingTx(ctx, tx, gid, mid)
		}
		return nil
	})
}

// RejectMember rejects a pending member and gives the invite use back.
// actor must still be the active owner inside the transaction.
func (s *Store) RejectMember(ctx context.Context, gid, mid string, actor Actor) error {
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		actor.Owner = true
		if _, err := requireActor(ctx, tx, gid, actor); err != nil {
			return err
		}
		var inviteID string
		err := tx.QueryRowContext(ctx, `UPDATE group_members SET status = 'rejected'
			WHERE group_id = ? AND member_id = ? AND status = 'pending' RETURNING invite_id`, gid, mid).Scan(&inviteID)
		if errors.Is(err, sql.ErrNoRows) {
			return notPendingTx(ctx, tx, gid, mid)
		}
		if err != nil {
			return err
		}
		if inviteID != "" {
			if _, err := tx.ExecContext(ctx, `UPDATE group_invites SET used_count = MAX(0, used_count - 1)
				WHERE group_id = ? AND invite_id = ?`, gid, inviteID); err != nil {
				return err
			}
		}
		return nil
	})
}

// notPendingTx distinguishes "no such member" from "not pending" inside tx.
func notPendingTx(ctx context.Context, tx *sql.Tx, gid, mid string) error {
	var one int
	err := tx.QueryRowContext(ctx, "SELECT 1 FROM group_members WHERE group_id = ? AND member_id = ?",
		gid, mid).Scan(&one)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrMemberNotFound
	case err != nil:
		return err
	}
	return ErrNotPending
}

func (s *Store) notPending(ctx context.Context, gid, mid string) error {
	if _, err := s.GetMember(ctx, gid, mid); err != nil {
		return err
	}
	return ErrNotPending
}

// MemberRemoval is the committed outcome of a kick or leave: the member,
// the posts tombstoned with it (Hub routes must be dropped) and the events
// written in the same transaction (to broadcast after commit).
type MemberRemoval struct {
	Member         *Member
	DeletedPostIDs []string
	Events         []*Event
}

// deleteMemberPostsTx tombstones every post by mid inside tx and writes one
// posts_bulk_deleted event with reason (nil event when mid had no posts).
func deleteMemberPostsTx(ctx context.Context, tx *sql.Tx, gid, mid, reason string, lim PostLimits, now int64) ([]string, *Event, error) {
	ids, err := queryStrings(ctx, tx, "SELECT post_id FROM group_posts WHERE group_id = ? AND author_member_id = ? ORDER BY seq",
		gid, mid)
	if err != nil || len(ids) == 0 {
		return nil, nil, err
	}
	for _, pid := range ids {
		if _, err := tombstonePost(ctx, tx, gid, pid, now, now+lim.TombstoneTTL); err != nil {
			return nil, nil, err
		}
	}
	ev, err := insertEvent(ctx, tx, gid, "posts_bulk_deleted", "", "",
		map[string]any{"count": len(ids), "reason": reason}, now)
	if err != nil {
		return nil, nil, err
	}
	return ids, ev, nil
}

// KickMember marks an active or pending member kicked (idempotent) on
// behalf of the owner actor. In ONE transaction it re-verifies the owner,
// updates the status, drops the member's bind code, optionally revokes the
// invite they joined with, optionally tombstones all their posts, and writes
// posts_bulk_deleted + member_kicked. Any failure rolls everything back. The
// owner cannot be kicked (ErrInvalidTarget).
func (s *Store) KickMember(ctx context.Context, gid, mid string, actor Actor, revokeInvite, deletePosts bool,
	lim PostLimits, now int64) (*MemberRemoval, error) {
	out := &MemberRemoval{}
	err := s.writeTx(ctx, func(tx *sql.Tx) error {
		actor.Owner = true
		if _, err := requireActor(ctx, tx, gid, actor); err != nil {
			return err
		}
		if mid == actor.MemberID {
			return ErrInvalidTarget
		}
		m, err := scanMember(tx.QueryRowContext(ctx,
			"SELECT "+memberCols+" FROM group_members WHERE group_id = ? AND member_id = ?", gid, mid))
		if err != nil {
			return err
		}
		switch {
		case m.Role == RoleOwner:
			return ErrInvalidTarget
		case m.Status == StatusLeft || m.Status == StatusRejected:
			return ErrMemberNotFound
		}
		if _, err := tx.ExecContext(ctx, "UPDATE group_members SET status = 'kicked' WHERE group_id = ? AND member_id = ?",
			gid, mid); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM group_bind_requests WHERE group_id = ? AND member_id = ?",
			gid, mid); err != nil {
			return err
		}
		if revokeInvite && m.InviteID != "" {
			if _, err := tx.ExecContext(ctx, "UPDATE group_invites SET revoked = 1 WHERE group_id = ? AND invite_id = ?",
				gid, m.InviteID); err != nil {
				return err
			}
		}
		if deletePosts {
			ids, ev, err := deleteMemberPostsTx(ctx, tx, gid, mid, "kicked", lim, now)
			if err != nil {
				return err
			}
			out.DeletedPostIDs = ids
			if ev != nil {
				out.Events = append(out.Events, ev)
			}
		}
		ev, err := insertEvent(ctx, tx, gid, "member_kicked", "", mid, nil, now)
		if err != nil {
			return err
		}
		out.Events = append(out.Events, ev)
		m.Status = StatusKicked
		out.Member = m
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// LeaveGroup marks the caller (active or pending) as left. The owner must
// transfer or dissolve. In ONE transaction it re-checks the caller's row,
// drops their bind code, optionally tombstones all their posts and writes
// posts_bulk_deleted + member_left.
func (s *Store) LeaveGroup(ctx context.Context, gid, mid string, deletePosts bool, lim PostLimits, now int64) (*MemberRemoval, error) {
	out := &MemberRemoval{}
	err := s.writeTx(ctx, func(tx *sql.Tx) error {
		m, err := scanMember(tx.QueryRowContext(ctx,
			"SELECT "+memberCols+" FROM group_members WHERE group_id = ? AND member_id = ?", gid, mid))
		if err != nil {
			return err
		}
		if m.Role == RoleOwner {
			return ErrOwnerCannotLeave
		}
		res, err := tx.ExecContext(ctx, `UPDATE group_members SET status = 'left'
			WHERE group_id = ? AND member_id = ? AND role = 'member' AND status IN ('active', 'pending')`, gid, mid)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrActorInactive
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM group_bind_requests WHERE group_id = ? AND member_id = ?",
			gid, mid); err != nil {
			return err
		}
		if deletePosts {
			ids, ev, err := deleteMemberPostsTx(ctx, tx, gid, mid, "left", lim, now)
			if err != nil {
				return err
			}
			out.DeletedPostIDs = ids
			if ev != nil {
				out.Events = append(out.Events, ev)
			}
		}
		ev, err := insertEvent(ctx, tx, gid, "member_left", "", mid, nil, now)
		if err != nil {
			return err
		}
		out.Events = append(out.Events, ev)
		m.Status = StatusLeft
		out.Member = m
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// TransferOwner hands the group from the current owner (from) to an active
// plugin member (to). In ONE transaction it re-verifies that from is still
// the active owner, swaps the roles, updates groups.owner_member_id and
// writes the owner_transferred event, which it returns for broadcast.
func (s *Store) TransferOwner(ctx context.Context, gid, from, to string, now int64) (*Event, error) {
	var ev *Event
	err := s.writeTx(ctx, func(tx *sql.Tx) error {
		if _, err := requireActor(ctx, tx, gid, AsOwner(from)); err != nil {
			return err
		}
		if to == from {
			return ErrInvalidTarget
		}
		var role, status, client string
		err := tx.QueryRowContext(ctx, "SELECT role, status, client_type FROM group_members WHERE group_id = ? AND member_id = ?",
			gid, to).Scan(&role, &status, &client)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && (role != RoleMember || status != StatusActive || client != ClientPlugin)) {
			return ErrInvalidTarget
		}
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE group_members SET role = 'member'
			WHERE group_id = ? AND member_id = ? AND role = 'owner' AND status = 'active'`, gid, from)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotOwner
		}
		if res, err = tx.ExecContext(ctx, `UPDATE group_members SET role = 'owner'
			WHERE group_id = ? AND member_id = ? AND role = 'member' AND status = 'active'`, gid, to); err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrInvalidTarget
		}
		if res, err = tx.ExecContext(ctx, `UPDATE groups SET owner_member_id = ?, updated_at = ?
			WHERE group_id = ? AND owner_member_id = ?`, to, now, gid, from); err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotOwner
		}
		ev, err = insertEvent(ctx, tx, gid, "owner_transferred", "", to, map[string]any{"from_member_id": from}, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	return ev, nil
}

// ---- invites ----

// inviteScopeTx re-derives, inside tx, which invites actor may manage: all
// ("") for the current owner, only their own while allow_member_invite is
// on, otherwise ErrNotOwner (→ 403 owner_only).
func inviteScopeTx(ctx context.Context, tx *sql.Tx, gid string, actor Actor) (string, error) {
	actor.Owner = false
	role, err := requireActor(ctx, tx, gid, actor)
	if err != nil {
		return "", err
	}
	if role == RoleOwner {
		var owner string
		if err := tx.QueryRowContext(ctx, "SELECT owner_member_id FROM groups WHERE group_id = ?", gid).Scan(&owner); err != nil {
			return "", err
		}
		if owner == actor.MemberID {
			return "", nil
		}
	}
	var allow int
	if err := tx.QueryRowContext(ctx, "SELECT allow_member_invite FROM groups WHERE group_id = ?", gid).Scan(&allow); err != nil {
		return "", err
	}
	if allow == 0 {
		return "", ErrNotOwner
	}
	return actor.MemberID, nil
}

// CreateInvite inserts inv (inv.CreatedBy is the actor) unless the group
// already has maxActive live (unrevoked, unexpired) invites. The actor's
// right to invite is re-verified inside the transaction. An id or code
// collision yields ErrExists.
func (s *Store) CreateInvite(ctx context.Context, inv *Invite, maxActive int, now int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if _, err := inviteScopeTx(ctx, tx, inv.GroupID, AsMember(inv.CreatedBy)); err != nil {
		return err
	}
	var live int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM group_invites
		WHERE group_id = ? AND revoked = 0 AND (expire_at IS NULL OR expire_at > ?)`, inv.GroupID, now).Scan(&live); err != nil {
		return err
	}
	if live >= maxActive {
		return ErrTooManyInvites
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO group_invites
		(invite_id, group_id, code_hash, created_by, max_uses, used_count, expire_at, revoked, created_at)
		VALUES (?, ?, ?, ?, ?, 0, ?, 0, ?) ON CONFLICT DO NOTHING`,
		inv.ID, inv.GroupID, inv.CodeHash, inv.CreatedBy, inv.MaxUses, inv.ExpireAt, inv.CreatedAt)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrExists
	}
	return tx.Commit()
}

// ListInvites returns the group's invites, newest first; createdBy "" = all.
func (s *Store) ListInvites(ctx context.Context, gid, createdBy string) ([]*Invite, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT invite_id, group_id, code_hash, created_by, max_uses, used_count,
		expire_at, revoked, created_at FROM group_invites WHERE group_id = ? AND (? = '' OR created_by = ?)
		ORDER BY created_at DESC, invite_id`, gid, createdBy, createdBy)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Invite
	for rows.Next() {
		var inv Invite
		var exp sql.NullInt64
		var revoked int
		if err := rows.Scan(&inv.ID, &inv.GroupID, &inv.CodeHash, &inv.CreatedBy, &inv.MaxUses, &inv.UsedCount,
			&exp, &revoked, &inv.CreatedAt); err != nil {
			return nil, err
		}
		if exp.Valid {
			v := exp.Int64
			inv.ExpireAt = &v
		}
		inv.Revoked = revoked != 0
		out = append(out, &inv)
	}
	return out, rows.Err()
}

// RevokeInvite revokes an invite (idempotent) on behalf of actor. The scope
// is re-derived inside the transaction: the current owner may revoke any
// invite of the group; a member (only while allow_member_invite is on) only
// their own. No matching invite → ErrInviteNotFound.
func (s *Store) RevokeInvite(ctx context.Context, gid, iid string, actor Actor) error {
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		createdBy, err := inviteScopeTx(ctx, tx, gid, actor)
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE group_invites SET revoked = 1
			WHERE group_id = ? AND invite_id = ? AND (? = '' OR created_by = ?)`, gid, iid, createdBy, createdBy)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrInviteNotFound
		}
		return nil
	})
}
