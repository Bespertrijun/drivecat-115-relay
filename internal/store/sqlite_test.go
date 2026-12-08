package store

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"sort"
	"testing"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "sub", "relay.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func ptr(v int64) *int64 { return &v }

func mk(id string, expire *int64, now int64) *Share {
	return &Share{
		ID: id, OwnerSecretHash: "hash-" + id, AuthToken: "tok-" + id,
		EncryptedManifest: []byte{1, 2, 3, 4}, HasPwd: true,
		CreatedAt: now, ExpireAt: expire, LastActiveAt: now,
	}
}

func TestOpenEnablesWAL(t *testing.T) {
	s := open(t)
	var mode string
	if err := s.db.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal_mode = %q (%v)", mode, err)
	}
	if err := s.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := Open("x?y"); err == nil {
		t.Fatal("path with '?' must be rejected")
	}
}

func TestCreateGetTouchDelete(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	if err := s.Create(ctx, mk("A", ptr(200), 100)); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(ctx, mk("A", nil, 100)); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate id: %v", err)
	}
	sh, err := s.Get(ctx, "A", 150, true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sh.EncryptedManifest, []byte{1, 2, 3, 4}) || sh.ManifestSize != 4 || !sh.HasPwd ||
		*sh.ExpireAt != 200 || sh.AuthToken != "tok-A" || sh.CreatedAt != 100 {
		t.Fatalf("get = %+v", sh)
	}
	if sh, _ := s.Get(ctx, "A", 150, false); sh.EncryptedManifest != nil {
		t.Fatal("manifest loaded without being asked")
	}
	if _, err := s.Get(ctx, "A", 200, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired share returned: %v", err)
	}
	if _, err := s.Get(ctx, "missing", 0, false); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}

	if err := s.Touch(ctx, "A", 160); err != nil {
		t.Fatal(err)
	}
	if sh, _ := s.Get(ctx, "A", 160, false); sh.LastActiveAt != 160 {
		t.Fatalf("touch: %d", sh.LastActiveAt)
	}
	_ = s.Touch(ctx, "A", 150) // never moves backwards
	if sh, _ := s.Get(ctx, "A", 160, false); sh.LastActiveAt != 160 {
		t.Fatalf("touch went backwards: %d", sh.LastActiveAt)
	}

	if err := s.Delete(ctx, "A", "wrong", 170); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete with wrong hash: %v", err)
	}
	if err := s.Delete(ctx, "A", "hash-A", 170); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "A", "hash-A", 170); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestVerifyClaims(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	_ = s.Create(ctx, mk("A", nil, 100))
	_ = s.Create(ctx, mk("B", ptr(150), 100))
	ok, err := s.VerifyClaims(ctx, []Claim{
		{"A", "hash-A"}, {"B", "hash-B"}, {"A", "wrong"}, {"C", "hash-C"},
	}, 160)
	if err != nil {
		t.Fatal(err)
	}
	if !ok["A"] || ok["B"] || ok["C"] || len(ok) != 1 {
		t.Fatalf("claims = %v", ok)
	}
	if sh, _ := s.Get(ctx, "A", 160, false); sh.LastActiveAt != 160 {
		t.Fatal("claim must refresh last_active_at")
	}
	if ok, err := s.VerifyClaims(ctx, nil, 0); err != nil || len(ok) != 0 {
		t.Fatal(ok, err)
	}
}

func TestGCAndTouchMany(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	_ = s.Create(ctx, mk("expired", ptr(1000), 0))
	_ = s.Create(ctx, mk("live", ptr(5000), 0))
	_ = s.Create(ctx, mk("dead", nil, 0))
	_ = s.Create(ctx, mk("online", nil, 0))
	_ = s.Create(ctx, mk("recent", nil, 900))

	missing, err := s.TouchMany(ctx, []string{"online", "gone", "expired"}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(missing)
	if len(missing) != 2 || missing[0] != "expired" || missing[1] != "gone" {
		t.Fatalf("missing = %v", missing)
	}
	ids, err := s.GC(ctx, 1000, 500) // dead if last_active_at <= 500
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(ids)
	if len(ids) != 2 || ids[0] != "dead" || ids[1] != "expired" {
		t.Fatalf("gc = %v", ids)
	}
	if n, _ := s.Count(ctx); n != 3 {
		t.Fatalf("rows = %d", n)
	}
	if ids, _ := s.GC(ctx, 1000, 500); len(ids) != 0 {
		t.Fatalf("second gc = %v", ids)
	}
}

func TestReopenPersists(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "relay.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Create(ctx, mk("A", nil, 1))
	s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.Get(ctx, "A", 2, true); err != nil {
		t.Fatal(err)
	}
}

func TestTouchManyBatches(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	var ids []string
	for i := 0; i < 1203; i++ {
		id := "id" + string(rune('A'+i%26)) + string(rune('a'+i/26%26)) + string(rune('0'+i/676))
		ids = append(ids, id)
		if i%2 == 0 {
			_ = s.Create(ctx, mk(id, nil, 0))
		}
	}
	missing, err := s.TouchMany(ctx, ids, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(missing) != 601 {
		t.Fatalf("missing = %d, want 601", len(missing))
	}
	if ids, _ := s.GC(ctx, 50, 49); len(ids) != 0 {
		t.Fatalf("touched shares collected: %v", len(ids))
	}
}
