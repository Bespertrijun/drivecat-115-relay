package store

// Group posts, events and bind codes (GROUPS_PROTOCOL.md §9.5, §9.7, §9.8).
//
// posts_ver is a per-group change counter: every post create / update /
// delete / eviction / invalid-report change does change_ver = ++posts_ver
// and stores it on the post (or its tombstone), so GET …/posts?since_ver=
// can return exactly what changed.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// Post errors.
var (
	ErrPostNotFound = errors.New("post not found")
	ErrNotAuthor    = errors.New("caller is not the post author")
	ErrPostTooLarge = errors.New("post does not fit in the group storage limit")
)

// maxEventsPerGroup is how many events each group keeps (§9.7).
const maxEventsPerGroup = 1000

// Post is one row of group_posts plus report counters for the viewer.
type Post struct {
	GroupID           string
	ID                string
	Seq               int64
	AuthorMemberID    string
	Revision          int64
	ChangeVer         int64
	EncryptedCard     []byte
	EncryptedManifest []byte // nil when not loaded
	ManifestSize      int
	CreatedAt         int64
	UpdatedAt         int64
	InvalidReports    int  // reports against the current revision
	MyReport          bool // the viewer reported the current revision
}

// PostLimits are the server-side caps applied to post writes.
type PostLimits struct {
	MaxPosts        int   // MAX_POSTS_PER_GROUP (the group's own max_posts may be lower)
	MaxStorageBytes int64 // MAX_GROUP_STORAGE_MB in bytes
	TombstoneTTL    int64 // seconds a post tombstone is kept
}

// Event is one row of group_events. Meta is a JSON object.
type Event struct {
	ID         int64
	GroupID    string
	Type       string
	TargetRole string // "" = everyone, otherwise only that role
	RefID      string
	Meta       string
	CreatedAt  int64
}

// PostResult describes a successful post create or update.
type PostResult struct {
	Seq       int64
	Revision  int64
	ChangeVer int64
	Evicted   []string // posts removed to make room (Hub routes must be dropped)
	Events    []*Event // events written in the same transaction (to broadcast)
}

// ---- shared transaction helpers ----

func bumpVer(ctx context.Context, tx *sql.Tx, gid string) (int64, error) {
	var v int64
	err := tx.QueryRowContext(ctx, "UPDATE groups SET posts_ver = posts_ver + 1 WHERE group_id = ? RETURNING posts_ver",
		gid).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrGroupNotFound
	}
	return v, err
}

// insertEvent appends an event and trims the group to its newest
// maxEventsPerGroup events, remembering the highest trimmed id.
func insertEvent(ctx context.Context, tx *sql.Tx, gid, typ, role, ref string, meta map[string]any, now int64) (*Event, error) {
	b := []byte("{}")
	if len(meta) > 0 {
		var err error
		if b, err = json.Marshal(meta); err != nil {
			return nil, err
		}
	}
	ev := &Event{GroupID: gid, Type: typ, TargetRole: role, RefID: ref, Meta: string(b), CreatedAt: now}
	if err := tx.QueryRowContext(ctx, `INSERT INTO group_events (group_id, event_type, target_role, ref_id, meta_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?) RETURNING event_id`, gid, typ, role, ref, ev.Meta, now).Scan(&ev.ID); err != nil {
		return nil, err
	}
	var cut int64
	err := tx.QueryRowContext(ctx, `SELECT event_id FROM group_events WHERE group_id = ?
		ORDER BY event_id DESC LIMIT 1 OFFSET ?`, gid, maxEventsPerGroup).Scan(&cut)
	if errors.Is(err, sql.ErrNoRows) {
		return ev, nil
	}
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM group_events WHERE group_id = ? AND event_id <= ?", gid, cut); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE groups SET events_trim_id = MAX(events_trim_id, ?) WHERE group_id = ?",
		cut, gid); err != nil {
		return nil, err
	}
	return ev, nil
}

// tombstonePost deletes a post (reports cascade) and records its tombstone
// with a fresh change_ver. It reports false when the post did not exist.
func tombstonePost(ctx context.Context, tx *sql.Tx, gid, pid string, now, expireAt int64) (bool, error) {
	res, err := tx.ExecContext(ctx, "DELETE FROM group_posts WHERE group_id = ? AND post_id = ?", gid, pid)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}
	ver, err := bumpVer(ctx, tx, gid)
	if err != nil {
		return false, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO group_post_tombstones (group_id, post_id, change_ver, deleted_at, expire_at)
		VALUES (?, ?, ?, ?, ?) ON CONFLICT(group_id, post_id) DO UPDATE SET change_ver = excluded.change_ver,
		deleted_at = excluded.deleted_at, expire_at = excluded.expire_at`, gid, pid, ver, now, expireAt)
	return err == nil, err
}

// evictOldest removes the oldest posts (updated_at, seq) other than exclude
// until addCount more posts fit under maxPosts and addBytes more manifest
// bytes fit under maxBytes. addBytes may be negative (a smaller update).
func evictOldest(ctx context.Context, tx *sql.Tx, gid, exclude string, maxPosts, addCount int,
	maxBytes, addBytes, now, expireAt int64) ([]string, error) {
	var count int
	var total int64
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*), COALESCE(SUM(manifest_size), 0) FROM group_posts WHERE group_id = ?",
		gid).Scan(&count, &total); err != nil {
		return nil, err
	}
	var evicted []string
	for (addCount > 0 && count+addCount > maxPosts) || total+addBytes > maxBytes {
		var pid string
		var size int64
		err := tx.QueryRowContext(ctx, `SELECT post_id, manifest_size FROM group_posts
			WHERE group_id = ? AND post_id != ? ORDER BY updated_at, seq LIMIT 1`, gid, exclude).Scan(&pid, &size)
		if errors.Is(err, sql.ErrNoRows) {
			break
		}
		if err != nil {
			return nil, err
		}
		if _, err := tombstonePost(ctx, tx, gid, pid, now, expireAt); err != nil {
			return nil, err
		}
		evicted = append(evicted, pid)
		count--
		total -= size
	}
	if total+addBytes > maxBytes {
		return nil, ErrPostTooLarge
	}
	return evicted, nil
}

func postMeta(seq, revision int64, author string) map[string]any {
	return map[string]any{"seq": seq, "revision": revision, "author_member_id": author}
}

// ---- posts ----

// CreatePost inserts p (GroupID, ID, AuthorMemberID, EncryptedCard,
// EncryptedManifest) as revision 1, evicting the oldest posts first when the
// group is full. A post id that exists or is still tombstoned → ErrExists.
func (s *Store) CreatePost(ctx context.Context, p *Post, lim PostLimits, now int64) (*PostResult, error) {
	size := int64(len(p.EncryptedManifest))
	if size > lim.MaxStorageBytes {
		return nil, ErrPostTooLarge
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	// The body may have taken up to a minute to read: re-verify the author
	// is still an active member under the write lock (P0-06).
	if _, err := requireActor(ctx, tx, p.GroupID, AsMember(p.AuthorMemberID)); err != nil {
		return nil, err
	}
	var maxPosts int
	var seq int64
	err = tx.QueryRowContext(ctx, "SELECT max_posts, next_post_seq FROM groups WHERE group_id = ?", p.GroupID).Scan(&maxPosts, &seq)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrGroupNotFound
	}
	if err != nil {
		return nil, err
	}
	var one int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM group_posts WHERE group_id = ? AND post_id = ?
		UNION ALL SELECT 1 FROM group_post_tombstones WHERE group_id = ? AND post_id = ? LIMIT 1`,
		p.GroupID, p.ID, p.GroupID, p.ID).Scan(&one)
	if err == nil {
		return nil, ErrExists
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	expireAt := now + lim.TombstoneTTL
	evicted, err := evictOldest(ctx, tx, p.GroupID, "", min(maxPosts, lim.MaxPosts), 1, lim.MaxStorageBytes, size, now, expireAt)
	if err != nil {
		return nil, err
	}
	ver, err := bumpVer(ctx, tx, p.GroupID)
	if err != nil {
		return nil, err
	}
	p.Seq, p.Revision, p.ChangeVer, p.ManifestSize, p.CreatedAt, p.UpdatedAt = seq, 1, ver, int(size), now, now
	if _, err := tx.ExecContext(ctx, `INSERT INTO group_posts (group_id, post_id, seq, author_member_id, revision,
		change_ver, encrypted_card, encrypted_manifest, manifest_size, created_at, updated_at)
		VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)`, p.GroupID, p.ID, seq, p.AuthorMemberID, ver, p.EncryptedCard,
		p.EncryptedManifest, size, now, now); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE groups SET next_post_seq = ? WHERE group_id = ?", seq+1, p.GroupID); err != nil {
		return nil, err
	}
	res := &PostResult{Seq: seq, Revision: 1, ChangeVer: ver, Evicted: evicted}
	if err := res.addEvents(ctx, tx, p.GroupID, "post_created", p.ID, postMeta(seq, 1, p.AuthorMemberID), now); err != nil {
		return nil, err
	}
	return res, tx.Commit()
}

// UpdatePost replaces the card and manifest of an existing post. p carries
// GroupID, ID, the caller as AuthorMemberID, the new Revision (current + 1)
// and both ciphertexts. Reports against older revisions are cleared.
func (s *Store) UpdatePost(ctx context.Context, p *Post, lim PostLimits, now int64) (*PostResult, error) {
	size := int64(len(p.EncryptedManifest))
	if size > lim.MaxStorageBytes {
		return nil, ErrPostTooLarge
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	// Re-verify the caller is still an active member under the write lock
	// (P0-06): the body may have taken up to a minute to read.
	if _, err := requireActor(ctx, tx, p.GroupID, AsMember(p.AuthorMemberID)); err != nil {
		return nil, err
	}
	var author string
	var rev, seq, oldSize int64
	err = tx.QueryRowContext(ctx, `SELECT author_member_id, revision, seq, manifest_size FROM group_posts
		WHERE group_id = ? AND post_id = ?`, p.GroupID, p.ID).Scan(&author, &rev, &seq, &oldSize)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrPostNotFound
	}
	if err != nil {
		return nil, err
	}
	if author != p.AuthorMemberID {
		return nil, ErrNotAuthor
	}
	if p.Revision != rev+1 {
		return nil, ErrVersionConflict
	}
	evicted, err := evictOldest(ctx, tx, p.GroupID, p.ID, 0, 0, lim.MaxStorageBytes, size-oldSize, now, now+lim.TombstoneTTL)
	if err != nil {
		return nil, err
	}
	ver, err := bumpVer(ctx, tx, p.GroupID)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE group_posts SET revision = ?, change_ver = ?, encrypted_card = ?,
		encrypted_manifest = ?, manifest_size = ?, updated_at = ? WHERE group_id = ? AND post_id = ?`,
		p.Revision, ver, p.EncryptedCard, p.EncryptedManifest, size, now, p.GroupID, p.ID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM group_post_reports WHERE group_id = ? AND post_id = ?",
		p.GroupID, p.ID); err != nil {
		return nil, err
	}
	p.Seq, p.ChangeVer, p.ManifestSize, p.UpdatedAt = seq, ver, int(size), now
	res := &PostResult{Seq: seq, Revision: p.Revision, ChangeVer: ver, Evicted: evicted}
	if err := res.addEvents(ctx, tx, p.GroupID, "post_updated", p.ID, postMeta(seq, p.Revision, author), now); err != nil {
		return nil, err
	}
	return res, tx.Commit()
}

// addEvents writes the main post event plus one posts_bulk_deleted event
// for any evictions.
func (r *PostResult) addEvents(ctx context.Context, tx *sql.Tx, gid, typ, pid string, meta map[string]any, now int64) error {
	ev, err := insertEvent(ctx, tx, gid, typ, "", pid, meta, now)
	if err != nil {
		return err
	}
	r.Events = append(r.Events, ev)
	if len(r.Evicted) > 0 {
		ev, err := insertEvent(ctx, tx, gid, "posts_bulk_deleted", "", "",
			map[string]any{"count": len(r.Evicted), "reason": "evicted"}, now)
		if err != nil {
			return err
		}
		r.Events = append(r.Events, ev)
	}
	return nil
}

// DeletePost tombstones a post on behalf of caller. Only its author or the
// current group owner may delete it; both the caller's active status and
// owner role are re-derived inside the transaction (P0-06).
func (s *Store) DeletePost(ctx context.Context, gid, pid, caller string, lim PostLimits, now int64) (*Event, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	role, err := requireActor(ctx, tx, gid, AsMember(caller))
	if err != nil {
		return nil, err
	}
	asOwner := role == RoleOwner
	var author string
	var seq int64
	err = tx.QueryRowContext(ctx, "SELECT author_member_id, seq FROM group_posts WHERE group_id = ? AND post_id = ?",
		gid, pid).Scan(&author, &seq)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrPostNotFound
	}
	if err != nil {
		return nil, err
	}
	if !asOwner && author != caller {
		return nil, ErrNotAuthor
	}
	if _, err := tombstonePost(ctx, tx, gid, pid, now, now+lim.TombstoneTTL); err != nil {
		return nil, err
	}
	ev, err := insertEvent(ctx, tx, gid, "post_deleted", "", pid, map[string]any{"seq": seq}, now)
	if err != nil {
		return nil, err
	}
	return ev, tx.Commit()
}

// DeleteMemberPosts tombstones every post by mid and writes one
// posts_bulk_deleted event with the given reason, in its own transaction.
// Kick / leave no longer call it: KickMember and LeaveGroup run the same
// deleteMemberPostsTx inside their membership transaction (2.9).
func (s *Store) DeleteMemberPosts(ctx context.Context, gid, mid, reason string, lim PostLimits, now int64) ([]string, *Event, error) {
	var ids []string
	var ev *Event
	err := s.writeTx(ctx, func(tx *sql.Tx) error {
		var err error
		ids, ev, err = deleteMemberPostsTx(ctx, tx, gid, mid, reason, lim, now)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return ids, ev, nil
}

func queryStrings(ctx context.Context, tx *sql.Tx, q string, args ...any) ([]string, error) {
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// postSelect selects posts with report counters; its single placeholder (the
// viewer member id) comes before any WHERE arguments.
func postSelect(withManifest bool) string {
	manifest := "NULL"
	if withManifest {
		manifest = "p.encrypted_manifest"
	}
	return `SELECT p.group_id, p.post_id, p.seq, p.author_member_id, p.revision, p.change_ver, p.encrypted_card, ` +
		manifest + `, p.manifest_size, p.created_at, p.updated_at,
		(SELECT COUNT(*) FROM group_post_reports r
		  WHERE r.group_id = p.group_id AND r.post_id = p.post_id AND r.post_revision = p.revision),
		EXISTS (SELECT 1 FROM group_post_reports r WHERE r.group_id = p.group_id AND r.post_id = p.post_id
		  AND r.post_revision = p.revision AND r.member_id = ?)
		FROM group_posts p`
}

func scanPost(r rowScanner) (*Post, error) {
	var p Post
	var mine int
	if err := r.Scan(&p.GroupID, &p.ID, &p.Seq, &p.AuthorMemberID, &p.Revision, &p.ChangeVer, &p.EncryptedCard,
		&p.EncryptedManifest, &p.ManifestSize, &p.CreatedAt, &p.UpdatedAt, &p.InvalidReports, &mine); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrPostNotFound
		}
		return nil, err
	}
	p.MyReport = mine != 0
	return &p, nil
}

// GetPost returns one post as seen by viewer.
func (s *Store) GetPost(ctx context.Context, gid, pid, viewer string, withManifest bool) (*Post, error) {
	return scanPost(s.db.QueryRowContext(ctx, postSelect(withManifest)+" WHERE p.group_id = ? AND p.post_id = ?",
		viewer, gid, pid))
}

// PostChanges is one page of GET …/posts.
type PostChanges struct {
	PostsVer     int64
	Reset        bool
	HasMore      bool
	NextSinceVer int64 // legacy watermark (unchanged dc115-group-v1 semantics)
	// Full is set for a full-snapshot page (since_ver=0, a reset, or a
	// cursor). SnapVer bounds the snapshot; with HasMore, NextAfter is the
	// change_ver to resume after (the API encodes both as next_cursor).
	Full           bool
	SnapVer        int64
	NextAfter      int64
	Posts          []*Post
	DeletedPostIDs []string
}

// PostQuery selects one page of GET …/posts.
type PostQuery struct {
	Since int64 // since_ver watermark; 0 starts a full snapshot
	// Cursor continues a full snapshot: posts with After < change_ver <=
	// SnapVer. Since is ignored when Cursor is set.
	Cursor         bool
	SnapVer, After int64
	Limit          int
	MaxBytes       int
}

// ListPostChanges returns one page in change_ver order, at most q.Limit
// entries and q.MaxBytes of encrypted cards (the first entry is always
// included). Everything — posts_ver, tomb_gc_ver, posts and tombstones — is
// read in ONE read-only transaction, i.e. one WAL snapshot (2.2).
//
// Incremental mode (Since > 0): posts and tombstones with Since <
// change_ver <= posts_ver. A Since older than the GC'd tombstones, or newer
// than posts_ver, restarts as a full snapshot with Reset set.
//
// Full mode (Since = 0, a reset, or Cursor): posts only (the client rebuilds
// from empty, so tombstones are irrelevant) with After < change_ver <=
// SnapVer. It never consults tomb_gc_ver, so continuing a snapshot cannot
// bounce back to reset=true after tombstone GC. Posts changed or deleted
// between pages leave the window and are caught by the incremental sync from
// SnapVer that follows. An invalid cursor restarts the snapshot with Reset.
func (s *Store) ListPostChanges(ctx context.Context, gid, viewer string, q PostQuery) (*PostChanges, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true}) // plain BEGIN: a WAL snapshot, no write lock
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // read-only
	var postsVer, gcVer int64
	err = tx.QueryRowContext(ctx, "SELECT posts_ver, tomb_gc_ver FROM groups WHERE group_id = ?", gid).Scan(&postsVer, &gcVer)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrGroupNotFound
	}
	if err != nil {
		return nil, err
	}
	out := &PostChanges{PostsVer: postsVer, Posts: []*Post{}, DeletedPostIDs: []string{}}
	full, since, upper := false, q.Since, postsVer
	switch {
	case q.Cursor:
		if q.SnapVer < 0 || q.SnapVer > postsVer || q.After < 0 || q.After > q.SnapVer {
			out.Reset = true // forged or foreign cursor: restart the snapshot
			full, since, upper = true, 0, postsVer
		} else {
			full, since, upper = true, q.After, q.SnapVer
		}
	case since == 0:
		full = true
	case since < 0 || since > postsVer || since < gcVer:
		out.Reset = true
		full, since = true, 0
	}

	rows, err := tx.QueryContext(ctx, postSelect(false)+
		" WHERE p.group_id = ? AND p.change_ver > ? AND p.change_ver <= ? ORDER BY p.change_ver LIMIT ?",
		viewer, gid, since, upper, q.Limit+1)
	if err != nil {
		return nil, err
	}
	var posts []*Post
	for rows.Next() {
		p, err := scanPost(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		posts = append(posts, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	type tomb struct {
		id  string
		ver int64
	}
	// Tombstones are returned in every mode (unchanged dc115-group-v1 page
	// contents). A full snapshot simply never checks tomb_gc_ver when it is
	// continued by cursor; tombstones GC'd meanwhile are merely absent, which
	// is harmless for a client rebuilding from empty.
	var tombs []tomb
	rows, err = tx.QueryContext(ctx, `SELECT post_id, change_ver FROM group_post_tombstones
		WHERE group_id = ? AND change_ver > ? AND change_ver <= ? ORDER BY change_ver LIMIT ?`, gid, since, upper, q.Limit+1)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var t tomb
		if err := rows.Scan(&t.id, &t.ver); err != nil {
			rows.Close()
			return nil, err
		}
		tombs = append(tombs, t)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	i, j, used, last := 0, 0, 0, since
	for (i < len(posts) || j < len(tombs)) && len(out.Posts)+len(out.DeletedPostIDs) < q.Limit {
		if j >= len(tombs) || (i < len(posts) && posts[i].ChangeVer < tombs[j].ver) {
			p := posts[i]
			if len(out.Posts)+len(out.DeletedPostIDs) > 0 && used+len(p.EncryptedCard) > q.MaxBytes {
				break
			}
			used += len(p.EncryptedCard)
			out.Posts = append(out.Posts, p)
			last = p.ChangeVer
			i++
		} else {
			out.DeletedPostIDs = append(out.DeletedPostIDs, tombs[j].id)
			last = tombs[j].ver
			j++
		}
	}
	out.HasMore = i < len(posts) || j < len(tombs)
	// Legacy watermark: unchanged, so existing clients never skip entries.
	out.NextSinceVer = upper
	if out.HasMore {
		out.NextSinceVer = last
	}
	if full {
		out.Full, out.SnapVer = true, upper
		if out.HasMore {
			out.NextAfter = last
		}
	}
	return out, tx.Commit()
}

// GroupStorage returns the post count and total manifest bytes.
func (s *Store) GroupStorage(ctx context.Context, gid string) (count int, bytes int64, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT COUNT(*), COALESCE(SUM(manifest_size), 0) FROM group_posts WHERE group_id = ?",
		gid).Scan(&count, &bytes)
	return count, bytes, err
}

// ReportInvalid adds (add) or withdraws mid's "unavailable on 115" report
// for the post's current revision. It reports whether anything changed; a
// change bumps the post's change_ver so other members see the new count.
func (s *Store) ReportInvalid(ctx context.Context, gid, pid, mid string, add bool, now int64) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	// Re-verify the reporter is still an active member under the write lock (P0-06).
	if _, err := requireActor(ctx, tx, gid, AsMember(mid)); err != nil {
		return false, err
	}
	var rev int64
	err = tx.QueryRowContext(ctx, "SELECT revision FROM group_posts WHERE group_id = ? AND post_id = ?", gid, pid).Scan(&rev)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrPostNotFound
	}
	if err != nil {
		return false, err
	}
	var res sql.Result
	if add {
		res, err = tx.ExecContext(ctx, `INSERT INTO group_post_reports (group_id, post_id, member_id, post_revision, created_at)
			VALUES (?, ?, ?, ?, ?) ON CONFLICT(group_id, post_id, member_id) DO UPDATE
			SET post_revision = excluded.post_revision, created_at = excluded.created_at
			WHERE group_post_reports.post_revision != excluded.post_revision`, gid, pid, mid, rev, now)
	} else {
		res, err = tx.ExecContext(ctx, `DELETE FROM group_post_reports
			WHERE group_id = ? AND post_id = ? AND member_id = ? AND post_revision = ?`, gid, pid, mid, rev)
	}
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, tx.Commit()
	}
	ver, err := bumpVer(ctx, tx, gid)
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE group_posts SET change_ver = ? WHERE group_id = ? AND post_id = ?",
		ver, gid, pid); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// ---- events ----

// AddEvent records a standalone event (member changes, bind codes, alerts).
func (s *Store) AddEvent(ctx context.Context, gid, typ, role, ref string, meta map[string]any, now int64) (*Event, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	ev, err := insertEvent(ctx, tx, gid, typ, role, ref, meta, now)
	if err != nil {
		return nil, err
	}
	return ev, tx.Commit()
}

// LastEventID returns the group's newest event id (0 when it has none).
func (s *Store) LastEventID(ctx context.Context, gid string) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, "SELECT COALESCE(MAX(event_id), 0) FROM group_events WHERE group_id = ?", gid).Scan(&id)
	return id, err
}

// EventPage is one page of GET …/events.
type EventPage struct {
	Events      []*Event
	LastEventID int64
	HasMore     bool
	Truncated   bool // events after afterID were already trimmed away
}

// ListEvents returns events after afterID visible to role, oldest first.
func (s *Store) ListEvents(ctx context.Context, gid, role string, afterID int64, limit int) (*EventPage, error) {
	var trimmed int64
	err := s.db.QueryRowContext(ctx, "SELECT events_trim_id FROM groups WHERE group_id = ?", gid).Scan(&trimmed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrGroupNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT event_id, group_id, event_type, target_role, ref_id, meta_json, created_at
		FROM group_events WHERE group_id = ? AND event_id > ? AND (target_role = '' OR target_role = ?)
		ORDER BY event_id LIMIT ?`, gid, afterID, role, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	page := &EventPage{Events: []*Event{}, Truncated: afterID < trimmed}
	for rows.Next() {
		var ev Event
		if err := rows.Scan(&ev.ID, &ev.GroupID, &ev.Type, &ev.TargetRole, &ev.RefID, &ev.Meta, &ev.CreatedAt); err != nil {
			return nil, err
		}
		page.Events = append(page.Events, &ev)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(page.Events) > limit {
		page.Events, page.HasMore = page.Events[:limit], true
	}
	if page.LastEventID, err = s.LastEventID(ctx, gid); err != nil {
		return nil, err
	}
	return page, nil
}

// ---- bind codes ----

// BindCode is one pending /bind registration (ciphertext only).
type BindCode struct {
	GroupID       string
	MemberID      string
	EncryptedBind []byte
	ExpireAt      int64
	CreatedAt     int64
}

// PutBindCode stores b, replacing the member's previous code. The member
// (b.MemberID) is re-verified as active inside the transaction (P0-06), so a
// member kicked while the request was in flight cannot leave a live code.
func (s *Store) PutBindCode(ctx context.Context, b *BindCode) error {
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		if _, err := requireActor(ctx, tx, b.GroupID, AsMember(b.MemberID)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO group_bind_requests (group_id, member_id, encrypted_bind, expire_at, created_at)
			VALUES (?, ?, ?, ?, ?) ON CONFLICT(group_id, member_id) DO UPDATE SET encrypted_bind = excluded.encrypted_bind,
			expire_at = excluded.expire_at, created_at = excluded.created_at`,
			b.GroupID, b.MemberID, b.EncryptedBind, b.ExpireAt, b.CreatedAt)
		return err
	})
}

// BindCursor is the keyset position of GET …/bind-codes paging: the last
// returned (created_at, member_id). The zero value starts from the oldest.
type BindCursor struct {
	CreatedAt int64
	MemberID  string
}

// ListBindCodes returns up to limit unexpired bind codes after cur, oldest
// first (created_at, member_id), and whether more follow. Only codes of
// members that are still active are listed.
func (s *Store) ListBindCodes(ctx context.Context, gid string, now int64, cur BindCursor, limit int) ([]*BindCode, bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT b.group_id, b.member_id, b.encrypted_bind, b.expire_at, b.created_at
		FROM group_bind_requests b JOIN group_members m ON m.group_id = b.group_id AND m.member_id = b.member_id
		WHERE b.group_id = ? AND b.expire_at > ? AND m.status = 'active'
		  AND (b.created_at > ? OR (b.created_at = ? AND b.member_id > ?))
		ORDER BY b.created_at, b.member_id LIMIT ?`,
		gid, now, cur.CreatedAt, cur.CreatedAt, cur.MemberID, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []*BindCode{}
	for rows.Next() {
		var b BindCode
		if err := rows.Scan(&b.GroupID, &b.MemberID, &b.EncryptedBind, &b.ExpireAt, &b.CreatedAt); err != nil {
			return nil, false, err
		}
		out = append(out, &b)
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

// Bind codes are consumed only through ConsumeBindCode (actor.go): an
// atomic, digest-conditioned delete that must remove exactly one row. The
// former idempotent DeleteBindCode was removed (P0-04).

// ---- GC ----

// GroupGCStats counts what one GCGroups pass removed.
type GroupGCStats struct {
	GroupTombstones int64
	PostTombstones  int64
	BindCodes       int64
}

// GCGroups removes expired group tombstones, post tombstones and bind codes.
// Before dropping post tombstones it raises each group's tomb_gc_ver, so a
// later since_ver inside the dropped range gets reset: true.
func (s *Store) GCGroups(ctx context.Context, now int64) (GroupGCStats, error) {
	var st GroupGCStats
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return st, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	res, err := tx.ExecContext(ctx, "DELETE FROM group_tombstones WHERE expire_at <= ?", now)
	if err != nil {
		return st, err
	}
	st.GroupTombstones, _ = res.RowsAffected()

	rows, err := tx.QueryContext(ctx, `SELECT group_id, MAX(change_ver) FROM group_post_tombstones
		WHERE expire_at <= ? GROUP BY group_id`, now)
	if err != nil {
		return st, err
	}
	type gcMark struct {
		gid string
		ver int64
	}
	var marks []gcMark
	for rows.Next() {
		var m gcMark
		if err := rows.Scan(&m.gid, &m.ver); err != nil {
			rows.Close()
			return st, err
		}
		marks = append(marks, m)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return st, err
	}
	for _, m := range marks {
		if _, err := tx.ExecContext(ctx, "UPDATE groups SET tomb_gc_ver = MAX(tomb_gc_ver, ?) WHERE group_id = ?",
			m.ver, m.gid); err != nil {
			return st, err
		}
	}
	if res, err = tx.ExecContext(ctx, "DELETE FROM group_post_tombstones WHERE expire_at <= ?", now); err != nil {
		return st, err
	}
	st.PostTombstones, _ = res.RowsAffected()
	if res, err = tx.ExecContext(ctx, "DELETE FROM group_bind_requests WHERE expire_at <= ?", now); err != nil {
		return st, err
	}
	st.BindCodes, _ = res.RowsAffected()
	return st, tx.Commit()
}
