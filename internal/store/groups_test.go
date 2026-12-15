package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
)

const gNow int64 = 1_700_000_000

var gLim = PostLimits{MaxPosts: 3, MaxStorageBytes: 100, TombstoneTTL: 3600}

func gOpen(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "groups.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func gHash(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

func gNewGroup(t *testing.T, s *Store, gid string) *Member {
	t.Helper()
	owner := &Member{ID: "Own3r" + gid[:7], SecretHash: gHash("owner-" + gid), ClientType: ClientPlugin,
		EncryptedProfile: []byte("owner-profile"), CreatedAt: gNow, ApprovedAt: gNow}
	g := &Group{ID: gid, EncryptedProfile: []byte("profile"), ProfileVersion: 1, MaxPosts: 500,
		CreatedAt: gNow, UpdatedAt: gNow}
	if err := s.CreateGroup(context.Background(), g, owner); err != nil {
		t.Fatal(err)
	}
	return owner
}

func gInvite(t *testing.T, s *Store, gid, iid, code string, maxUses int, expireAt *int64) {
	t.Helper()
	// CreateInvite re-verifies the creator inside its transaction (P0-06), so
	// the creator must be a real active member: the owner made by gNewGroup.
	inv := &Invite{ID: iid, GroupID: gid, CodeHash: gHash(code), CreatedBy: "Own3r" + gid[:7], MaxUses: maxUses,
		ExpireAt: expireAt, CreatedAt: gNow}
	if err := s.CreateInvite(context.Background(), inv, 200, gNow); err != nil {
		t.Fatal(err)
	}
}

func gJoin(s *Store, gid, mid, code, client string, maxPending int) (*Member, error) {
	m := &Member{GroupID: gid, ID: mid, SecretHash: gHash("secret-" + gid + mid), ClientType: client,
		EncryptedProfile: []byte("member")}
	return m, s.JoinGroup(context.Background(), gHash(code), m, maxPending, gNow)
}

func gUsed(t *testing.T, s *Store, gid, iid string) int {
	t.Helper()
	invs, err := s.ListInvites(context.Background(), gid, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, inv := range invs {
		if inv.ID == iid {
			return inv.UsedCount
		}
	}
	t.Fatalf("invite %s not found", iid)
	return 0
}

func gPost(t *testing.T, s *Store, gid, pid, author string, size int, now int64) *PostResult {
	t.Helper()
	res, err := s.CreatePost(context.Background(), &Post{GroupID: gid, ID: pid, AuthorMemberID: author,
		EncryptedCard: []byte("card-" + pid), EncryptedManifest: make([]byte, size)}, gLim, now)
	if err != nil {
		t.Fatalf("create %s: %v", pid, err)
	}
	return res
}

func gStatus(t *testing.T, s *Store, gid, mid string) string {
	t.Helper()
	m, err := s.GetMember(context.Background(), gid, mid)
	if err != nil {
		t.Fatal(err)
	}
	return m.Status
}

func TestGroupSchemaForeignKeys(t *testing.T) {
	s := gOpen(t)
	var on int
	if err := s.db.QueryRow("PRAGMA foreign_keys").Scan(&on); err != nil || on != 1 {
		t.Fatalf("foreign_keys = %d, err = %v", on, err)
	}
}

func TestCreateAndUpdateGroup(t *testing.T) {
	s, ctx := gOpen(t), context.Background()
	owner := gNewGroup(t, s, "Gr0up1Abc2De")
	g, err := s.GetGroup(ctx, "Gr0up1Abc2De", gNow)
	if err != nil || g.OwnerMemberID != owner.ID || g.PostsVer != 0 || g.NextPostSeq != 1 || g.ProfileVersion != 1 {
		t.Fatalf("group = %+v, err = %v", g, err)
	}
	m, err := s.MemberBySecret(ctx, g.ID, owner.SecretHash)
	if err != nil || m.Role != RoleOwner || m.Status != StatusActive {
		t.Fatalf("owner = %+v, err = %v", m, err)
	}
	dup := &Member{ID: "Another1Own3", SecretHash: gHash("x"), ClientType: ClientPlugin, EncryptedProfile: []byte("p")}
	if err := s.CreateGroup(ctx, &Group{ID: g.ID, EncryptedProfile: []byte("p"), ProfileVersion: 1, MaxPosts: 5}, dup); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate group: %v", err)
	}
	if _, err := s.GetGroup(ctx, "Missing00000", gNow); !errors.Is(err, ErrGroupNotFound) {
		t.Fatalf("missing group: %v", err)
	}

	if _, err := s.UpdateGroup(ctx, g.ID, GroupUpdate{EncryptedProfile: []byte("v3"), ProfileVersion: 3},
		AsOwner(owner.ID), gNow); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("skipped version: %v", err)
	}
	// A non-owner (or unknown) actor is refused inside the transaction (P0-06).
	if _, err := s.UpdateGroup(ctx, g.ID, GroupUpdate{}, AsOwner("NotTheOwner1"), gNow); !errors.Is(err, ErrActorInactive) {
		t.Fatalf("unknown actor update: %v", err)
	}
	limit, open := 20, true
	g, err = s.UpdateGroup(ctx, g.ID, GroupUpdate{EncryptedProfile: []byte("v2"), ProfileVersion: 2, MaxPosts: &limit,
		AllowMemberInvite: &open}, AsOwner(owner.ID), gNow+5)
	if err != nil || g.ProfileVersion != 2 || string(g.EncryptedProfile) != "v2" || g.MaxPosts != 20 ||
		!g.AllowMemberInvite || g.RequireApproval || g.UpdatedAt != gNow+5 {
		t.Fatalf("updated = %+v, err = %v", g, err)
	}
}

func TestJoinReservesInviteAtomically(t *testing.T) {
	s, ctx := gOpen(t), context.Background()
	gid := "JoinGroup001"
	owner := gNewGroup(t, s, gid)
	expired := gNow
	gInvite(t, s, gid, "invOnce00001", "once-code", 1, nil)
	gInvite(t, s, gid, "invUnlim0001", "unlim-code", 0, nil)
	gInvite(t, s, gid, "invExpired01", "expired-code", 0, &expired)
	gInvite(t, s, gid, "invRevoked01", "revoked-code", 0, nil)
	if err := s.RevokeInvite(ctx, gid, "invRevoked01", AsMember(owner.ID)); err != nil {
		t.Fatal(err)
	}

	m, err := gJoin(s, gid, "memberOnce01", "once-code", ClientPlugin, 50)
	if err != nil || m.Status != StatusActive || m.InviteID != "invOnce00001" || m.Role != RoleMember {
		t.Fatalf("join = %+v, err = %v", m, err)
	}
	for _, code := range []string{"once-code", "expired-code", "revoked-code", "wrong-code"} {
		if _, err := gJoin(s, gid, "memberFail01", code, ClientWeb, 50); !errors.Is(err, ErrInvalidInvite) {
			t.Errorf("%s: err = %v", code, err)
		}
	}
	if used := gUsed(t, s, gid, "invOnce00001"); used != 1 {
		t.Fatalf("used_count = %d", used)
	}

	if _, err := gJoin(s, gid, "memberUnlim1", "unlim-code", ClientWeb, 50); err != nil {
		t.Fatal(err)
	}
	// A member id collision fails after the reservation; the use must be given back.
	if _, err := gJoin(s, gid, "memberUnlim1", "unlim-code", ClientWeb, 50); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate member: %v", err)
	}
	if used := gUsed(t, s, gid, "invUnlim0001"); used != 1 {
		t.Fatalf("reservation not rolled back: used_count = %d", used)
	}
	if _, err := gJoin(s, "NoSuchGroup1", "memberX00001", "unlim-code", ClientWeb, 50); !errors.Is(err, ErrGroupNotFound) {
		t.Fatalf("unknown group: %v", err)
	}
}

func TestJoinConcurrentReservation(t *testing.T) {
	s := gOpen(t)
	gid := "ConcGroup001"
	gNewGroup(t, s, gid)
	gInvite(t, s, gid, "invConc00001", "conc-code", 5, nil)
	var (
		wg         sync.WaitGroup
		mu         sync.Mutex
		ok, nope   int
		unexpected []error
	)
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := gJoin(s, gid, fmt.Sprintf("conc%08d", i), "conc-code", ClientPlugin, 50)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrInvalidInvite):
				nope++
			default:
				unexpected = append(unexpected, err)
			}
		}()
	}
	wg.Wait()
	if ok != 5 || nope != 15 || len(unexpected) > 0 {
		t.Fatalf("ok = %d, rejected = %d, errors = %v", ok, nope, unexpected)
	}
	if used := gUsed(t, s, gid, "invConc00001"); used != 5 {
		t.Fatalf("used_count = %d", used)
	}
}

func TestApprovalFlow(t *testing.T) {
	s, ctx := gOpen(t), context.Background()
	gid := "ApprGroup001"
	owner := gNewGroup(t, s, gid)
	actor := AsOwner(owner.ID)
	req := true
	if _, err := s.UpdateGroup(ctx, gid, GroupUpdate{RequireApproval: &req}, actor, gNow); err != nil {
		t.Fatal(err)
	}
	gInvite(t, s, gid, "invAppr00001", "appr-code", 0, nil)
	for _, mid := range []string{"apprMember01", "apprMember02"} {
		m, err := gJoin(s, gid, mid, "appr-code", ClientPlugin, 2)
		if err != nil || m.Status != StatusPending || m.ApprovedAt != 0 {
			t.Fatalf("%s = %+v, err = %v", mid, m, err)
		}
	}
	if _, err := gJoin(s, gid, "apprMember03", "appr-code", ClientPlugin, 2); !errors.Is(err, ErrTooManyPending) {
		t.Fatalf("pending cap: %v", err)
	}
	if used := gUsed(t, s, gid, "invAppr00001"); used != 2 {
		t.Fatalf("used_count = %d", used)
	}

	// A pending member is not an active actor (P0-06).
	if err := s.ApproveMember(ctx, gid, "apprMember02", AsOwner("apprMember01"), gNow); !errors.Is(err, ErrActorInactive) {
		t.Fatalf("pending actor approve: %v", err)
	}
	if err := s.RejectMember(ctx, gid, "apprMember02", actor); err != nil {
		t.Fatal(err)
	}
	if used := gUsed(t, s, gid, "invAppr00001"); used != 1 || gStatus(t, s, gid, "apprMember02") != StatusRejected {
		t.Fatalf("reject did not roll back: used_count = %d", used)
	}
	if err := s.RejectMember(ctx, gid, "apprMember02", actor); !errors.Is(err, ErrNotPending) {
		t.Fatalf("second reject: %v", err)
	}
	if err := s.ApproveMember(ctx, gid, "apprMember01", actor, gNow+5); err != nil {
		t.Fatal(err)
	}
	m, _ := s.GetMember(ctx, gid, "apprMember01")
	if m.Status != StatusActive || m.ApprovedAt != gNow+5 {
		t.Fatalf("approved = %+v", m)
	}
	// An active non-owner may not approve or reject.
	if err := s.ApproveMember(ctx, gid, "nobody000000", AsOwner("apprMember01"), gNow); !errors.Is(err, ErrNotOwner) {
		t.Fatalf("non-owner approve: %v", err)
	}
	if err := s.RejectMember(ctx, gid, "nobody000000", AsOwner("apprMember01")); !errors.Is(err, ErrNotOwner) {
		t.Fatalf("non-owner reject: %v", err)
	}
	if err := s.ApproveMember(ctx, gid, "apprMember01", actor, gNow); !errors.Is(err, ErrNotPending) {
		t.Fatalf("second approve: %v", err)
	}
	if err := s.ApproveMember(ctx, gid, "nobody000000", actor, gNow); !errors.Is(err, ErrMemberNotFound) {
		t.Fatalf("approve unknown: %v", err)
	}
	if active, pending, err := s.MemberCounts(ctx, gid); err != nil || active != 2 || pending != 0 {
		t.Fatalf("counts = %d/%d, err = %v", active, pending, err)
	}
}

func TestKickLeaveTransfer(t *testing.T) {
	s, ctx := gOpen(t), context.Background()
	gid := "KickGroup001"
	owner := gNewGroup(t, s, gid)
	gInvite(t, s, gid, "invKick00001", "kick-code", 0, nil)
	gInvite(t, s, gid, "invKick00002", "kick-code-2", 0, nil)
	for _, j := range []struct{ mid, code, client string }{
		{"kickMember01", "kick-code", ClientPlugin}, {"kickMember02", "kick-code-2", ClientWeb},
		{"kickMember04", "kick-code-2", ClientPlugin}, {"kickMember05", "kick-code-2", ClientWeb},
		{"kickMember06", "kick-code-2", ClientPlugin},
	} {
		if _, err := gJoin(s, gid, j.mid, j.code, j.client, 50); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PutBindCode(ctx, &BindCode{GroupID: gid, MemberID: "kickMember01", EncryptedBind: []byte("b"),
		ExpireAt: gNow + 600, CreatedAt: gNow}); err != nil {
		t.Fatal(err)
	}

	kick := AsOwner(owner.ID)
	rm, err := s.KickMember(ctx, gid, "kickMember01", kick, true, false, gLim, gNow)
	if err != nil || rm.Member.Status != StatusKicked || gStatus(t, s, gid, "kickMember01") != StatusKicked ||
		len(rm.DeletedPostIDs) != 0 || len(rm.Events) != 1 || rm.Events[0].Type != "member_kicked" ||
		rm.Events[0].RefID != "kickMember01" {
		t.Fatalf("kick = %+v, err = %v", rm, err)
	}
	if codes, _, _ := s.ListBindCodes(ctx, gid, gNow, BindCursor{}, 100); len(codes) != 0 {
		t.Fatalf("bind code survived the kick: %d", len(codes))
	}
	if _, err := gJoin(s, gid, "kickMember03", "kick-code", ClientPlugin, 50); !errors.Is(err, ErrInvalidInvite) {
		t.Fatalf("invite of kicked member still usable: %v", err)
	}
	if _, err := s.KickMember(ctx, gid, owner.ID, kick, false, false, gLim, gNow); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("kick owner: %v", err)
	}
	if _, err := s.KickMember(ctx, gid, "nobody000000", kick, false, false, gLim, gNow); !errors.Is(err, ErrMemberNotFound) {
		t.Fatalf("kick unknown: %v", err)
	}

	if _, err := s.LeaveGroup(ctx, gid, owner.ID, false, gLim, gNow); !errors.Is(err, ErrOwnerCannotLeave) {
		t.Fatalf("owner leave: %v", err)
	}
	lr, err := s.LeaveGroup(ctx, gid, "kickMember02", false, gLim, gNow)
	if err != nil || len(lr.Events) != 1 || lr.Events[0].Type != "member_left" || gStatus(t, s, gid, "kickMember02") != StatusLeft {
		t.Fatalf("leave = %+v, err = %v", lr, err)
	}
	// The handler answers 403 member_left before reaching the store; inside
	// the store a repeated leave is an inactive actor.
	if _, err := s.LeaveGroup(ctx, gid, "kickMember02", false, gLim, gNow); !errors.Is(err, ErrActorInactive) {
		t.Fatalf("second leave: %v", err)
	}

	for _, to := range []string{"kickMember02", "kickMember05", "kickMember01", "nobody000000"} {
		if _, err := s.TransferOwner(ctx, gid, owner.ID, to, gNow); !errors.Is(err, ErrInvalidTarget) {
			t.Errorf("transfer to %s: %v", to, err)
		}
	}
	ev, err := s.TransferOwner(ctx, gid, owner.ID, "kickMember04", gNow+1)
	if err != nil || ev == nil || ev.Type != "owner_transferred" || ev.RefID != "kickMember04" ||
		ev.Meta != `{"from_member_id":"`+owner.ID+`"}` {
		t.Fatalf("transfer event = %+v, err = %v", ev, err)
	}
	g, _ := s.GetGroup(ctx, gid, gNow)
	old, _ := s.GetMember(ctx, gid, owner.ID)
	if g.OwnerMemberID != "kickMember04" || old.Role != RoleMember {
		t.Fatalf("owner = %s, old role = %s", g.OwnerMemberID, old.Role)
	}
	if _, err := s.TransferOwner(ctx, gid, owner.ID, "kickMember06", gNow); !errors.Is(err, ErrNotOwner) {
		t.Fatalf("stale owner transfer: %v", err)
	}
	// The demoted owner can no longer kick (re-checked inside the transaction).
	if _, err := s.KickMember(ctx, gid, "kickMember06", kick, false, true, gLim, gNow); !errors.Is(err, ErrNotOwner) {
		t.Fatalf("stale owner kick: %v", err)
	}

	// Kick with delete_posts: status, tombstones and both events in ONE
	// transaction (2.9); other members' posts survive.
	gPost(t, s, gid, "kickPost0001", "kickMember06", 5, gNow+1)
	gPost(t, s, gid, "kickPost0002", "kickMember06", 5, gNow+2)
	gPost(t, s, gid, "kickPost0003", "kickMember04", 5, gNow+3)
	rm, err = s.KickMember(ctx, gid, "kickMember06", AsOwner("kickMember04"), false, true, gLim, gNow+4)
	if err != nil || fmt.Sprint(rm.DeletedPostIDs) != "[kickPost0001 kickPost0002]" || len(rm.Events) != 2 ||
		rm.Events[0].Type != "posts_bulk_deleted" || rm.Events[0].Meta != `{"count":2,"reason":"kicked"}` ||
		rm.Events[1].Type != "member_kicked" {
		t.Fatalf("kick with posts = %+v, err = %v", rm, err)
	}
	if _, err := s.GetPost(ctx, gid, "kickPost0001", "", false); !errors.Is(err, ErrPostNotFound) {
		t.Fatalf("kicked member's post survived: %v", err)
	}
	if _, err := s.GetPost(ctx, gid, "kickPost0003", "", false); err != nil {
		t.Fatalf("other member's post deleted: %v", err)
	}
	if ids, ev, err := s.DeleteMemberPosts(ctx, gid, "kickMember06", "kicked", gLim, gNow+5); err != nil || ids != nil || ev != nil {
		t.Fatalf("no posts left: ids = %v, event = %v, err = %v", ids, ev, err)
	}
}

func TestDissolveGroup(t *testing.T) {
	s, ctx := gOpen(t), context.Background()
	gid := "DissGroup001"
	owner := gNewGroup(t, s, gid)
	gInvite(t, s, gid, "invDiss00001", "diss-code", 0, nil)
	if _, err := gJoin(s, gid, "dissMember01", "diss-code", ClientPlugin, 50); err != nil {
		t.Fatal(err)
	}
	gPost(t, s, gid, "dissPost0001", "dissMember01", 5, gNow)
	// An active non-owner cannot dissolve (re-checked inside the transaction).
	if err := s.DissolveGroup(ctx, gid, AsOwner("dissMember01"), gNow, gNow+100); !errors.Is(err, ErrNotOwner) {
		t.Fatalf("non-owner dissolve: %v", err)
	}
	if err := s.DissolveGroup(ctx, gid, AsOwner(owner.ID), gNow, gNow+100); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetGroup(ctx, gid, gNow+1); !errors.Is(err, ErrGroupDissolved) {
		t.Fatalf("during tombstone: %v", err)
	}
	if _, err := s.GetGroup(ctx, gid, gNow+100); !errors.Is(err, ErrGroupNotFound) {
		t.Fatalf("after tombstone expiry: %v", err)
	}
	if _, err := s.GetMember(ctx, gid, "dissMember01"); !errors.Is(err, ErrMemberNotFound) {
		t.Fatalf("members must cascade: %v", err)
	}
	if invs, _ := s.ListInvites(ctx, gid, ""); len(invs) != 0 {
		t.Fatalf("invites must cascade: %d", len(invs))
	}
	if _, err := s.GetPost(ctx, gid, "dissPost0001", "", false); !errors.Is(err, ErrPostNotFound) {
		t.Fatalf("posts must cascade: %v", err)
	}
	// The in-transaction actor check sees the live tombstone (→ 410, as the
	// handler's loadGroup already answers before reaching the store).
	if err := s.DissolveGroup(ctx, gid, AsOwner(owner.ID), gNow, gNow+100); !errors.Is(err, ErrGroupDissolved) {
		t.Fatalf("second dissolve: %v", err)
	}
	newOwner := &Member{ID: "NewOwner0001", SecretHash: gHash("n"), ClientType: ClientPlugin, EncryptedProfile: []byte("p")}
	if err := s.CreateGroup(ctx, &Group{ID: gid, EncryptedProfile: []byte("p"), ProfileVersion: 1, MaxPosts: 5}, newOwner); !errors.Is(err, ErrExists) {
		t.Fatalf("id reuse during tombstone: %v", err)
	}
	st, err := s.GCGroups(ctx, gNow+100)
	if err != nil || st.GroupTombstones != 1 {
		t.Fatalf("gc = %+v, err = %v", st, err)
	}
	gNewGroup(t, s, gid) // id is free again after GC
}

func TestPostEviction(t *testing.T) {
	s, ctx := gOpen(t), context.Background()
	gid := "EvictGroup01"
	owner := gNewGroup(t, s, gid)
	for i := 1; i <= 3; i++ {
		res := gPost(t, s, gid, fmt.Sprintf("post%08d", i), owner.ID, 10, gNow+int64(i))
		if res.Seq != int64(i) || res.ChangeVer != int64(i) || res.Revision != 1 || len(res.Evicted) != 0 {
			t.Fatalf("post %d = %+v", i, res)
		}
	}
	// Count cap (3) evicts post 1; storage (100) then also evicts post 2.
	res := gPost(t, s, gid, "post00000004", owner.ID, 90, gNow+4)
	if fmt.Sprint(res.Evicted) != "[post00000001 post00000002]" || res.Seq != 4 || res.ChangeVer != 6 {
		t.Fatalf("result = %+v", res)
	}
	if len(res.Events) != 2 || res.Events[0].Type != "post_created" || res.Events[1].Type != "posts_bulk_deleted" ||
		res.Events[1].Meta != `{"count":2,"reason":"evicted"}` {
		t.Fatalf("events = %+v %+v", res.Events[0], res.Events[len(res.Events)-1])
	}
	if count, total, err := s.GroupStorage(ctx, gid); err != nil || count != 2 || total != 100 {
		t.Fatalf("storage = %d/%d, err = %v", count, total, err)
	}
	_, err := s.CreatePost(ctx, &Post{GroupID: gid, ID: "post00000009", AuthorMemberID: owner.ID,
		EncryptedCard: []byte("c"), EncryptedManifest: make([]byte, 101)}, gLim, gNow+5)
	if !errors.Is(err, ErrPostTooLarge) {
		t.Fatalf("oversized post: %v", err)
	}
	_, err = s.CreatePost(ctx, &Post{GroupID: gid, ID: "post00000001", AuthorMemberID: owner.ID,
		EncryptedCard: []byte("c"), EncryptedManifest: []byte("m")}, gLim, gNow+5)
	if !errors.Is(err, ErrExists) {
		t.Fatalf("tombstoned id reused: %v", err)
	}
}

func TestUpdateDeleteAndReports(t *testing.T) {
	s, ctx := gOpen(t), context.Background()
	gid := "UpdGroup0001"
	owner := gNewGroup(t, s, gid)
	gInvite(t, s, gid, "invUpd000001", "upd-code", 0, nil)
	if _, err := gJoin(s, gid, "updMember001", "upd-code", ClientWeb, 50); err != nil {
		t.Fatal(err)
	}
	gPost(t, s, gid, "postA0000001", owner.ID, 10, gNow)
	gPost(t, s, gid, "postB0000001", owner.ID, 10, gNow+1)

	if changed, err := s.ReportInvalid(ctx, gid, "postB0000001", "updMember001", true, gNow); err != nil || !changed {
		t.Fatalf("report: %v %v", changed, err)
	}
	if changed, _ := s.ReportInvalid(ctx, gid, "postB0000001", "updMember001", true, gNow); changed {
		t.Fatal("repeated report must not change anything")
	}
	p, err := s.GetPost(ctx, gid, "postB0000001", "updMember001", true)
	if err != nil || p.InvalidReports != 1 || !p.MyReport || p.ChangeVer != 3 || len(p.EncryptedManifest) != 10 {
		t.Fatalf("post = %+v, err = %v", p, err)
	}
	if p, _ := s.GetPost(ctx, gid, "postB0000001", owner.ID, false); p.MyReport || p.EncryptedManifest != nil {
		t.Fatalf("owner view = %+v", p)
	}

	upd := func(author string, rev int64, size int) (*PostResult, error) {
		return s.UpdatePost(ctx, &Post{GroupID: gid, ID: "postB0000001", AuthorMemberID: author, Revision: rev,
			EncryptedCard: []byte("card2"), EncryptedManifest: make([]byte, size)}, gLim, gNow+10)
	}
	if _, err := upd("updMember001", 2, 10); !errors.Is(err, ErrNotAuthor) {
		t.Fatalf("non-author update: %v", err)
	}
	if _, err := upd(owner.ID, 3, 10); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("skipped revision: %v", err)
	}
	// Growing post B to 95 bytes evicts post A, never post B itself.
	res, err := upd(owner.ID, 2, 95)
	if err != nil || res.Revision != 2 || fmt.Sprint(res.Evicted) != "[postA0000001]" || res.Events[0].Type != "post_updated" {
		t.Fatalf("update = %+v, err = %v", res, err)
	}
	if p, _ := s.GetPost(ctx, gid, "postB0000001", "updMember001", false); p.InvalidReports != 0 || p.MyReport || p.Revision != 2 {
		t.Fatalf("reports not cleared: %+v", p)
	}
	if _, err := upd(owner.ID, 3, 101); !errors.Is(err, ErrPostTooLarge) {
		t.Fatalf("oversized update: %v", err)
	}

	// The owner right is re-derived from the caller's current role inside the
	// transaction (P0-06): a plain member is never treated as owner.
	if _, err := s.DeletePost(ctx, gid, "postB0000001", "updMember001", gLim, gNow); !errors.Is(err, ErrNotAuthor) {
		t.Fatalf("non-author delete: %v", err)
	}
	if _, err := s.DeletePost(ctx, gid, "postB0000001", "nobody000000", gLim, gNow); !errors.Is(err, ErrActorInactive) {
		t.Fatalf("unknown actor delete: %v", err)
	}
	ev, err := s.DeletePost(ctx, gid, "postB0000001", owner.ID, gLim, gNow)
	if err != nil || ev.Type != "post_deleted" || ev.RefID != "postB0000001" {
		t.Fatalf("owner delete: %+v, %v", ev, err)
	}
	if _, err := s.DeletePost(ctx, gid, "postB0000001", owner.ID, gLim, gNow); !errors.Is(err, ErrPostNotFound) {
		t.Fatalf("second delete: %v", err)
	}
	if _, err := s.ReportInvalid(ctx, gid, "postB0000001", "updMember001", true, gNow); !errors.Is(err, ErrPostNotFound) {
		t.Fatalf("report on deleted post: %v", err)
	}
}

func TestListPostChangesPagingAndReset(t *testing.T) {
	s, ctx := gOpen(t), context.Background()
	gid := "SyncGroup001"
	owner := gNewGroup(t, s, gid)
	for i := 1; i <= 3; i++ {
		gPost(t, s, gid, fmt.Sprintf("post%08d", i), owner.ID, 10, gNow+int64(i))
	}
	gPost(t, s, gid, "post00000004", owner.ID, 90, gNow+4) // change_ver: p3=3, tomb p1=4, tomb p2=5, p4=6

	page := func(since int64, limit, maxBytes int) string {
		t.Helper()
		c, err := s.ListPostChanges(ctx, gid, owner.ID, PostQuery{Since: since, Limit: limit, MaxBytes: maxBytes})
		if err != nil {
			t.Fatal(err)
		}
		var posts []string
		for _, p := range c.Posts {
			posts = append(posts, fmt.Sprintf("%s@%d", p.ID[len(p.ID)-1:], p.ChangeVer))
		}
		var dels []string
		for _, id := range c.DeletedPostIDs {
			dels = append(dels, id[len(id)-1:])
		}
		return fmt.Sprintf("ver=%d reset=%v more=%v next=%d posts=%v deleted=%v",
			c.PostsVer, c.Reset, c.HasMore, c.NextSinceVer, posts, dels)
	}
	for _, tc := range []struct {
		since           int64
		limit, maxBytes int
		want            string
	}{
		{0, 200, 1 << 20, "ver=6 reset=false more=false next=6 posts=[3@3 4@6] deleted=[1 2]"},
		{3, 200, 1 << 20, "ver=6 reset=false more=false next=6 posts=[4@6] deleted=[1 2]"},
		{6, 200, 1 << 20, "ver=6 reset=false more=false next=6 posts=[] deleted=[]"},
		{0, 2, 1 << 20, "ver=6 reset=false more=true next=4 posts=[3@3] deleted=[1]"},
		{4, 2, 1 << 20, "ver=6 reset=false more=false next=6 posts=[4@6] deleted=[2]"},
		// The first entry always fits; tombstones carry no card bytes.
		{0, 200, 1, "ver=6 reset=false more=true next=5 posts=[3@3] deleted=[1 2]"},
		{7, 200, 1 << 20, "ver=6 reset=true more=false next=6 posts=[3@3 4@6] deleted=[1 2]"},
		{-1, 200, 1 << 20, "ver=6 reset=true more=false next=6 posts=[3@3 4@6] deleted=[1 2]"},
	} {
		if got := page(tc.since, tc.limit, tc.maxBytes); got != tc.want {
			t.Errorf("since=%d limit=%d bytes=%d:\n got  %s\n want %s", tc.since, tc.limit, tc.maxBytes, got, tc.want)
		}
	}

	st, err := s.GCGroups(ctx, gNow+4+gLim.TombstoneTTL)
	if err != nil || st.PostTombstones != 2 {
		t.Fatalf("gc = %+v, err = %v", st, err)
	}
	if got := page(4, 200, 1<<20); got != "ver=6 reset=true more=false next=6 posts=[3@3 4@6] deleted=[]" {
		t.Errorf("since inside GC'd range: %s", got)
	}
	if got := page(5, 200, 1<<20); got != "ver=6 reset=false more=false next=6 posts=[4@6] deleted=[]" {
		t.Errorf("since at GC boundary: %s", got)
	}
	if _, err := s.ListPostChanges(ctx, "NoSuchGroup1", "", PostQuery{Limit: 10, MaxBytes: 10}); !errors.Is(err, ErrGroupNotFound) {
		t.Fatalf("unknown group: %v", err)
	}
}

func TestEventsTrimAndRoles(t *testing.T) {
	s, ctx := gOpen(t), context.Background()
	gid := "EventGroup01"
	gNewGroup(t, s, gid)
	ownerOnly, err := s.AddEvent(ctx, gid, "member_pending", RoleOwner, "pendingMemb1", nil, gNow)
	if err != nil {
		t.Fatal(err)
	}
	public, err := s.AddEvent(ctx, gid, "member_joined", "", "joinedMemb01", map[string]any{"n": 1}, gNow)
	if err != nil || public.Meta != `{"n":1}` || ownerOnly.Meta != "{}" {
		t.Fatalf("events = %+v %+v, err = %v", ownerOnly, public, err)
	}
	if p, _ := s.ListEvents(ctx, gid, RoleMember, 0, 100); len(p.Events) != 1 || p.Events[0].ID != public.ID ||
		p.LastEventID != public.ID || p.Truncated {
		t.Fatalf("member view = %+v", p)
	}
	if p, _ := s.ListEvents(ctx, gid, RoleOwner, 0, 100); len(p.Events) != 2 {
		t.Fatalf("owner view = %d events", len(p.Events))
	}

	for i := range maxEventsPerGroup {
		if _, err := s.AddEvent(ctx, gid, "profile_updated", "", "", map[string]any{"i": i}, gNow); err != nil {
			t.Fatal(err)
		}
	}
	p, err := s.ListEvents(ctx, gid, RoleOwner, 0, 2*maxEventsPerGroup)
	if err != nil || len(p.Events) != maxEventsPerGroup || !p.Truncated || p.HasMore || p.Events[0].ID <= public.ID {
		t.Fatalf("after trim: %d events, truncated=%v more=%v err=%v", len(p.Events), p.Truncated, p.HasMore, err)
	}
	if p2, _ := s.ListEvents(ctx, gid, RoleMember, 0, 500); len(p2.Events) != 500 || !p2.HasMore || !p2.Truncated {
		t.Fatalf("paged: %d events, more=%v", len(p2.Events), p2.HasMore)
	}
	if p3, _ := s.ListEvents(ctx, gid, RoleMember, p.LastEventID, 10); len(p3.Events) != 0 || p3.Truncated || p3.HasMore {
		t.Fatalf("caught up: %+v", p3)
	}
}

func TestBindCodesAndMeta(t *testing.T) {
	s, ctx := gOpen(t), context.Background()
	gid := "BindGroup001"
	owner := gNewGroup(t, s, gid)
	own := AsOwner(owner.ID)
	gInvite(t, s, gid, "invBind00001", "bind-code", 0, nil)
	for _, mid := range []string{"bindMember01", "bindMember02", "bindMember03"} {
		if _, err := gJoin(s, gid, mid, "bind-code", ClientPlugin, 50); err != nil {
			t.Fatal(err)
		}
	}
	put := func(mid, blob string, exp int64) {
		t.Helper()
		if err := s.PutBindCode(ctx, &BindCode{GroupID: gid, MemberID: mid, EncryptedBind: []byte(blob),
			ExpireAt: exp, CreatedAt: gNow}); err != nil {
			t.Fatal(err)
		}
	}
	// Only active members may register a code (re-checked in the transaction).
	if err := s.PutBindCode(ctx, &BindCode{GroupID: gid, MemberID: "nobody000000", EncryptedBind: []byte("x"),
		ExpireAt: gNow + 600, CreatedAt: gNow}); !errors.Is(err, ErrActorInactive) {
		t.Fatalf("non-member bind code: %v", err)
	}
	put("bindMember01", "old", gNow+600)
	oldDigest := BindDigest([]byte("old"))
	put("bindMember01", "new", gNow+600) // replaces the previous code
	put("bindMember02", "expired", gNow)
	codes, more, err := s.ListBindCodes(ctx, gid, gNow, BindCursor{}, 100)
	if err != nil || more || len(codes) != 1 || codes[0].MemberID != "bindMember01" ||
		!bytes.Equal(codes[0].EncryptedBind, []byte("new")) || codes[0].Digest() != BindDigest([]byte("new")) {
		t.Fatalf("codes = %+v, more = %v, err = %v", codes, more, err)
	}
	digest := codes[0].Digest()

	// Refused consumptions remove nothing (P0-04).
	if err := s.ConsumeBindCode(ctx, gid, "bindMember01", digest, AsOwner("bindMember02"), gNow); !errors.Is(err, ErrNotOwner) {
		t.Fatalf("non-owner consume: %v", err)
	}
	if err := s.ConsumeBindCode(ctx, gid, "bindMember01", oldDigest, own, gNow); !errors.Is(err, ErrBindCodeNotFound) {
		t.Fatalf("stale digest consume: %v", err)
	}
	if err := s.ConsumeBindCode(ctx, gid, "bindMember02", BindDigest([]byte("expired")), own, gNow); !errors.Is(err, ErrBindCodeNotFound) {
		t.Fatalf("expired consume: %v", err)
	}
	if st, err := s.GCGroups(ctx, gNow); err != nil || st.BindCodes != 1 {
		t.Fatalf("gc = %+v, err = %v", st, err)
	}

	// Concurrent consumption of one code: exactly one winner, never a silent success.
	var (
		wg           sync.WaitGroup
		mu           sync.Mutex
		wins, losses int
		unexpected   []error
	)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := s.ConsumeBindCode(ctx, gid, "bindMember01", digest, own, gNow)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				wins++
			case errors.Is(err, ErrBindCodeNotFound):
				losses++
			default:
				unexpected = append(unexpected, err)
			}
		}()
	}
	wg.Wait()
	if wins != 1 || losses != 7 || len(unexpected) > 0 {
		t.Fatalf("wins = %d, losses = %d, errors = %v", wins, losses, unexpected)
	}
	if codes, _, _ := s.ListBindCodes(ctx, gid, gNow, BindCursor{}, 100); len(codes) != 0 {
		t.Fatalf("codes left: %d", len(codes))
	}

	// Keyset paging (2.18).
	put("bindMember01", "p1", gNow+600)
	put("bindMember02", "p2", gNow+600)
	put("bindMember03", "p3", gNow+600)
	page1, more, err := s.ListBindCodes(ctx, gid, gNow, BindCursor{}, 2)
	if err != nil || !more || len(page1) != 2 || page1[0].MemberID != "bindMember01" || page1[1].MemberID != "bindMember02" {
		t.Fatalf("page1 = %+v, more = %v, err = %v", page1, more, err)
	}
	last := page1[1]
	page2, more, err := s.ListBindCodes(ctx, gid, gNow, BindCursor{CreatedAt: last.CreatedAt, MemberID: last.MemberID}, 2)
	if err != nil || more || len(page2) != 1 || page2[0].MemberID != "bindMember03" {
		t.Fatalf("page2 = %+v, more = %v, err = %v", page2, more, err)
	}

	// A code whose member stopped being active is neither listed nor consumable.
	if _, err := s.db.ExecContext(ctx, "UPDATE group_members SET status = 'kicked' WHERE group_id = ? AND member_id = ?",
		gid, "bindMember03"); err != nil {
		t.Fatal(err)
	}
	if codes, _, _ := s.ListBindCodes(ctx, gid, gNow, BindCursor{}, 100); len(codes) != 2 {
		t.Fatalf("inactive member's code listed: %d codes", len(codes))
	}
	if err := s.ConsumeBindCode(ctx, gid, "bindMember03", page2[0].Digest(), own, gNow); !errors.Is(err, ErrBindCodeNotFound) {
		t.Fatalf("inactive member consume: %v", err)
	}

	v1, err := s.MetaGetOrCreate(ctx, "handoff_hmac_key", func() ([]byte, error) { return []byte("first"), nil })
	if err != nil || string(v1) != "first" {
		t.Fatalf("v1 = %q, err = %v", v1, err)
	}
	v2, err := s.MetaGetOrCreate(ctx, "handoff_hmac_key", func() ([]byte, error) { return []byte("second"), nil })
	if err != nil || string(v2) != "first" {
		t.Fatalf("stored value must be stable: %q, err = %v", v2, err)
	}
	boom := errors.New("boom")
	if _, err := s.MetaGetOrCreate(ctx, "other", func() ([]byte, error) { return nil, boom }); !errors.Is(err, boom) {
		t.Fatalf("generator error: %v", err)
	}
}

// TestUpdateMemberProfileRevoked: the profile write re-verifies the member
// inside its own transaction, so a kick, leave or dissolve that committed
// after the handler authenticated (while the body was being read) refuses
// the update and leaves the stored profile untouched (P0-06).
func TestUpdateMemberProfileRevoked(t *testing.T) {
	s, ctx := gOpen(t), context.Background()
	gid := "ProfGroup001"
	owner := gNewGroup(t, s, gid)
	gInvite(t, s, gid, "invProf00001", "prof-code", 0, nil)
	for _, mid := range []string{"profMember01", "profMember02", "profMember03"} {
		if _, err := gJoin(s, gid, mid, "prof-code", ClientPlugin, 50); err != nil {
			t.Fatal(err)
		}
	}
	profile := func(mid string) []byte {
		t.Helper()
		m, err := s.GetMember(ctx, gid, mid)
		if err != nil {
			t.Fatal(err)
		}
		return m.EncryptedProfile
	}

	// Active member: the update is applied.
	if err := s.UpdateMemberProfile(ctx, gid, "profMember01", []byte("new-profile")); err != nil {
		t.Fatalf("active update: %v", err)
	}
	if got := profile("profMember01"); !bytes.Equal(got, []byte("new-profile")) {
		t.Fatalf("profile = %q", got)
	}

	// Kicked after authentication: refused, profile unchanged.
	if _, err := s.KickMember(ctx, gid, "profMember01", AsOwner(owner.ID), false, false, gLim, gNow); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateMemberProfile(ctx, gid, "profMember01", []byte("after-kick")); !errors.Is(err, ErrActorInactive) {
		t.Fatalf("kicked update: err = %v, want ErrActorInactive", err)
	}
	if got := profile("profMember01"); !bytes.Equal(got, []byte("new-profile")) {
		t.Fatalf("kicked member's profile changed: %q", got)
	}

	// Left after authentication: refused, profile unchanged.
	if _, err := s.LeaveGroup(ctx, gid, "profMember02", false, gLim, gNow); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateMemberProfile(ctx, gid, "profMember02", []byte("after-leave")); !errors.Is(err, ErrActorInactive) {
		t.Fatalf("left update: err = %v, want ErrActorInactive", err)
	}
	if got := profile("profMember02"); !bytes.Equal(got, []byte("member")) {
		t.Fatalf("left member's profile changed: %q", got)
	}

	// Unknown member: refused as an inactive actor.
	if err := s.UpdateMemberProfile(ctx, gid, "nobody000000", []byte("x")); !errors.Is(err, ErrActorInactive) {
		t.Fatalf("unknown member update: err = %v, want ErrActorInactive", err)
	}

	// Dissolved after authentication: 410 group_dissolved.
	if err := s.DissolveGroup(ctx, gid, AsOwner(owner.ID), gNow, gNow+100); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateMemberProfile(ctx, gid, "profMember03", []byte("after-dissolve")); !errors.Is(err, ErrGroupDissolved) {
		t.Fatalf("dissolved update: err = %v, want ErrGroupDissolved", err)
	}
}
