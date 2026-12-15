package store

// Actor re-verification and one-shot bind-code consumption
// (GROUPS_PROTOCOL.md §9.0, §9.8).
//
// The API authenticates a caller before it reads the request body, which may
// take up to a minute. Permissions can be revoked in that window (kick,
// leave, owner transfer, dissolve), so every sensitive write re-checks its
// actor as the first statement of its own transaction. The DSN uses
// _txlock=immediate: the check and the write hold the same write lock, so no
// revocation can commit in between.

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
)

// Actor errors.
var (
	// ErrActorInactive: the caller is no longer an active member (→ 403).
	ErrActorInactive = errors.New("caller is no longer an active member")
	// ErrBindCodeNotFound: no unexpired bind code with that digest for an
	// active member — never registered, expired, replaced or already
	// consumed (→ 404 bind_code_not_found).
	ErrBindCodeNotFound = errors.New("bind code not found")
)

// Actor is the member performing a write. Owner requires the caller to be
// the group's current owner (groups.owner_member_id and role owner).
type Actor struct {
	MemberID string
	Owner    bool
}

// AsMember / AsOwner build an Actor.
func AsMember(mid string) Actor { return Actor{MemberID: mid} }
func AsOwner(mid string) Actor  { return Actor{MemberID: mid, Owner: true} }

// requireActor verifies a inside tx and returns the actor's current role.
// A missing group yields ErrGroupDissolved (live tombstone) or
// ErrGroupNotFound; a missing or non-active member ErrActorInactive; a
// non-owner for an owner action ErrNotOwner.
func requireActor(ctx context.Context, tx *sql.Tx, gid string, a Actor) (string, error) {
	var role, status, owner string
	err := tx.QueryRowContext(ctx, `SELECT m.role, m.status, g.owner_member_id
		FROM groups g LEFT JOIN group_members m ON m.group_id = g.group_id AND m.member_id = ?
		WHERE g.group_id = ?`, a.MemberID, gid).Scan(&nullStr{&role}, &nullStr{&status}, &owner)
	if errors.Is(err, sql.ErrNoRows) {
		var one int
		e := tx.QueryRowContext(ctx, "SELECT 1 FROM group_tombstones WHERE group_id = ?", gid).Scan(&one)
		switch {
		case e == nil:
			return "", ErrGroupDissolved
		case errors.Is(e, sql.ErrNoRows):
			return "", ErrGroupNotFound
		default:
			return "", e
		}
	}
	if err != nil {
		return "", err
	}
	if status != StatusActive {
		return "", ErrActorInactive
	}
	if a.Owner && (role != RoleOwner || owner != a.MemberID) {
		return "", ErrNotOwner
	}
	return role, nil
}

// nullStr scans a nullable TEXT column into a string (NULL → "").
type nullStr struct{ dst *string }

func (n *nullStr) Scan(v any) error {
	var s sql.NullString
	if err := s.Scan(v); err != nil {
		return err
	}
	*n.dst = s.String
	return nil
}

// writeTx runs fn in one immediate transaction, committing when fn returns
// nil and rolling back otherwise.
func (s *Store) writeTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// VerifyActor re-verifies a in its own transaction without writing anything.
// Endpoints whose effect is not a database write (the §9.8 remote command)
// call it after reading the request body, so a kick, leave, owner transfer
// or dissolve committed meanwhile is noticed (P0-06). The errors are those
// of requireActor.
func (s *Store) VerifyActor(ctx context.Context, gid string, a Actor) error {
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		_, err := requireActor(ctx, tx, gid, a)
		return err
	})
}

// ---- bind-code digests ----

// BindDigest is the bind code's version tag: lowercase hex
// SHA-256(encrypted_bind bytes). GET …/bind-codes returns it and
// DELETE …/bind-codes/{mid}?digest= must echo it.
func BindDigest(encryptedBind []byte) string {
	sum := sha256.Sum256(encryptedBind)
	return hex.EncodeToString(sum[:])
}

// Digest returns BindDigest(b.EncryptedBind).
func (b *BindCode) Digest() string { return BindDigest(b.EncryptedBind) }

// ConsumeBindCode atomically consumes mid's bind code on behalf of the
// owner actor. In one transaction it re-verifies the owner, checks that the
// stored code still has the given digest, is unexpired and that mid is an
// active member, and deletes exactly that row. Anything else — a replaced,
// expired or already consumed code, or a member who left — yields
// ErrBindCodeNotFound, so a code can bind at most one account.
func (s *Store) ConsumeBindCode(ctx context.Context, gid, mid, digest string, actor Actor, now int64) error {
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		if _, err := requireActor(ctx, tx, gid, actor); err != nil {
			return err
		}
		var blob []byte
		var created int64
		err := tx.QueryRowContext(ctx, `SELECT b.encrypted_bind, b.created_at FROM group_bind_requests b
			JOIN group_members m ON m.group_id = b.group_id AND m.member_id = b.member_id
			WHERE b.group_id = ? AND b.member_id = ? AND b.expire_at > ? AND m.status = 'active'`,
			gid, mid, now).Scan(&blob, &created)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrBindCodeNotFound
		}
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare([]byte(BindDigest(blob)), []byte(digest)) != 1 {
			return ErrBindCodeNotFound
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM group_bind_requests
			WHERE group_id = ? AND member_id = ? AND created_at = ? AND encrypted_bind = ? AND expire_at > ?`,
			gid, mid, created, blob, now)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return ErrBindCodeNotFound
		}
		return nil
	})
}
