// Package store persists shares in SQLite (WAL mode, pure-Go driver).
//
// Times are Unix seconds. A share is "live" while expire_at IS NULL or
// expire_at > now; expired rows behave as missing until GC removes them.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite" // registers the "sqlite" driver
)

// ErrNotFound is returned when a share does not exist or has expired.
var ErrNotFound = errors.New("share not found")

// ErrExists is returned by Create when the share_id is already taken.
var ErrExists = errors.New("share id already exists")

// Share is one row of the shares table.
type Share struct {
	ID                string
	OwnerSecretHash   string // hex SHA-256 of owner_secret
	AuthToken         string // 64 lowercase hex
	EncryptedManifest []byte // decoded payload (0x01 || nonce || ct); nil when not loaded
	ManifestSize      int
	HasPwd            bool
	CreatedAt         int64
	ExpireAt          *int64 // nil = long-term
	LastActiveAt      int64
}

// Store wraps the SQLite database.
type Store struct {
	db *sql.DB
}

const schema = `
CREATE TABLE IF NOT EXISTS shares (
    share_id           TEXT PRIMARY KEY,
    owner_secret_hash  TEXT NOT NULL,
    auth_token         TEXT NOT NULL,
    encrypted_manifest BLOB NOT NULL,
    manifest_size      INTEGER NOT NULL,
    has_pwd            INTEGER NOT NULL DEFAULT 0,
    created_at         INTEGER NOT NULL,
    expire_at          INTEGER,
    last_active_at     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_shares_expire ON shares(expire_at) WHERE expire_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_shares_active ON shares(last_active_at) WHERE expire_at IS NULL;
`

// Open opens (creating if needed) the database at path and applies the schema.
func Open(path string) (*Store, error) {
	if strings.ContainsRune(path, '?') {
		return nil, errors.New("database path must not contain '?'")
	}
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create database directory: %w", err)
		}
	}
	// foreign_keys is a per-connection setting; putting it in the DSN applies
	// it to every pooled connection (group rows cascade on dissolve).
	dsn := path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)" +
		"&_pragma=synchronous(NORMAL)&_pragma=temp_store(MEMORY)&_pragma=foreign_keys(1)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(8)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	if err := applyGroupSchema(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("apply group schema: %w", err)
	}
	var mode string
	if err := db.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil {
		db.Close()
		return nil, err
	}
	if !strings.EqualFold(mode, "wal") {
		db.Close()
		return nil, fmt.Errorf("could not enable WAL mode (journal_mode=%s)", mode)
	}
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Ping checks database connectivity.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// Create inserts a new share. It returns ErrExists if the id is taken.
func (s *Store) Create(ctx context.Context, sh *Share) error {
	res, err := s.db.ExecContext(ctx, `INSERT INTO shares
		(share_id, owner_secret_hash, auth_token, encrypted_manifest, manifest_size, has_pwd, created_at, expire_at, last_active_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(share_id) DO NOTHING`,
		sh.ID, sh.OwnerSecretHash, sh.AuthToken, sh.EncryptedManifest, len(sh.EncryptedManifest),
		boolInt(sh.HasPwd), sh.CreatedAt, sh.ExpireAt, sh.LastActiveAt)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrExists
	}
	return nil
}

// Get returns a live share. With withManifest=false the manifest blob is not read.
func (s *Store) Get(ctx context.Context, id string, now int64, withManifest bool) (*Share, error) {
	cols := "share_id, owner_secret_hash, auth_token, manifest_size, has_pwd, created_at, expire_at, last_active_at"
	if withManifest {
		cols += ", encrypted_manifest"
	}
	row := s.db.QueryRowContext(ctx, "SELECT "+cols+" FROM shares WHERE share_id = ? AND (expire_at IS NULL OR expire_at > ?)", id, now)
	var (
		sh     Share
		hasPwd int
		exp    sql.NullInt64
	)
	dst := []any{&sh.ID, &sh.OwnerSecretHash, &sh.AuthToken, &sh.ManifestSize, &hasPwd, &sh.CreatedAt, &exp, &sh.LastActiveAt}
	if withManifest {
		dst = append(dst, &sh.EncryptedManifest)
	}
	if err := row.Scan(dst...); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	sh.HasPwd = hasPwd != 0
	if exp.Valid {
		v := exp.Int64
		sh.ExpireAt = &v
	}
	return &sh, nil
}

// Touch refreshes last_active_at of a live share.
func (s *Store) Touch(ctx context.Context, id string, now int64) error {
	_, err := s.db.ExecContext(ctx,
		"UPDATE shares SET last_active_at = ? WHERE share_id = ? AND last_active_at < ? AND (expire_at IS NULL OR expire_at > ?)",
		now, id, now, now)
	return err
}

// Delete removes a live share whose owner secret hash matches. It returns
// ErrNotFound when the share is missing, expired or the secret is wrong.
func (s *Store) Delete(ctx context.Context, id, ownerSecretHash string, now int64) error {
	res, err := s.db.ExecContext(ctx,
		"DELETE FROM shares WHERE share_id = ? AND owner_secret_hash = ? AND (expire_at IS NULL OR expire_at > ?)",
		id, ownerSecretHash, now)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Claim is one (share_id, owner secret hash) pair from a WebSocket register.
type Claim struct {
	ShareID         string
	OwnerSecretHash string
}

// VerifyClaims checks each claim against live shares and refreshes
// last_active_at of the valid ones. It returns the set of valid share ids.
func (s *Store) VerifyClaims(ctx context.Context, claims []Claim, now int64) (map[string]bool, error) {
	ok := make(map[string]bool, len(claims))
	if len(claims) == 0 {
		return ok, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	stmt, err := tx.PrepareContext(ctx,
		"UPDATE shares SET last_active_at = ? WHERE share_id = ? AND owner_secret_hash = ? AND (expire_at IS NULL OR expire_at > ?)")
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	for _, c := range claims {
		res, err := stmt.ExecContext(ctx, now, c.ShareID, c.OwnerSecretHash, now)
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			ok[c.ShareID] = true
		}
	}
	return ok, tx.Commit()
}

// TouchMany refreshes last_active_at for the given (online) shares and
// returns the ids that no longer exist as live shares. Work is committed in
// batches so a large online set never holds the write lock for long.
func (s *Store) TouchMany(ctx context.Context, ids []string, now int64) (missing []string, err error) {
	const batch = 500
	for len(ids) > 0 {
		n := min(batch, len(ids))
		m, err := s.touchBatch(ctx, ids[:n], now)
		if err != nil {
			return missing, err
		}
		missing = append(missing, m...)
		ids = ids[n:]
	}
	return missing, nil
}

func (s *Store) touchBatch(ctx context.Context, ids []string, now int64) (missing []string, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	stmt, err := tx.PrepareContext(ctx,
		"UPDATE shares SET last_active_at = ? WHERE share_id = ? AND (expire_at IS NULL OR expire_at > ?)")
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	for _, id := range ids {
		res, err := stmt.ExecContext(ctx, now, id, now)
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			missing = append(missing, id)
		}
	}
	return missing, tx.Commit()
}

// GC deletes expired shares (expire_at <= now) and dead long-term shares
// (expire_at IS NULL AND last_active_at <= deadBefore). It returns the
// deleted share ids.
func (s *Store) GC(ctx context.Context, now, deadBefore int64) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `DELETE FROM shares
		WHERE (expire_at IS NOT NULL AND expire_at <= ?)
		   OR (expire_at IS NULL AND last_active_at <= ?)
		RETURNING share_id`, now, deadBefore)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// Count returns the number of rows (live or not yet collected).
func (s *Store) Count(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM shares").Scan(&n)
	return n, err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
