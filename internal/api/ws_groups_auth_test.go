package api

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/Bespertrijun/drivecat-115-relay/internal/hub"
)

// 2.3: a (gid, IP) auth lockout answers group_auth with the TEMPORARY reason
// rate_limited instead of not_found, so a legitimate member reconnecting from
// a locked-out address keeps its credential; the credential stays valid.
func TestGroupAuthRateLimitedIsTemporary(t *testing.T) {
	e := groupEnv(t, func(o *envOpts) { o.cfg.AuthFailPerHour = 2 })
	g := e.newGroup()
	const ip = "203.0.113.7"
	for i := 0; i < 2; i++ {
		c := e.dial("X-Real-Ip", ip)
		if r := firstReason(t, c.groupAuth(g.ID, "wrong-secret-"+randHex(8))); r[g.ID] != "not_found" {
			t.Fatalf("wrong credential #%d: reasons = %v, want not_found", i+1, r)
		}
	}
	c := e.dial("X-Real-Ip", ip)
	if r := firstReason(t, c.groupAuth(g.ID, g.OwnerSecret)); r[g.ID] != "rate_limited" {
		t.Fatalf("locked-out address: reasons = %v, want rate_limited", r)
	}
	// Another address with the same credential is accepted: nothing permanent.
	other := e.dial("X-Real-Ip", "203.0.113.8")
	if acc, _ := other.groupAuth(g.ID, g.OwnerSecret)["accepted"].([]any); len(acc) != 1 {
		t.Fatal("credential no longer accepted after a lockout elsewhere")
	}
}

// 2.3: when the Hub's revocation generation keeps changing on every attempt
// (ErrAuthStale maxAuthRetries times), group_auth answers the TEMPORARY
// reason retry_later instead of not_found; the credential stays valid.
func TestGroupAuthRetryLaterOnRepeatedRevocationRace(t *testing.T) {
	e := groupEnv(t)
	g := e.newGroup()
	var calls atomic.Int32
	hook := func(*wsSession, context.Context, string, string, uint64) (*groupAuthAccepted, string, error) {
		calls.Add(1)
		return nil, "", hub.ErrAuthStale
	}
	authAttemptHook.Store(&hook)
	t.Cleanup(func() { authAttemptHook.Store(nil) })

	c := e.dial()
	if r := firstReason(t, c.groupAuth(g.ID, g.OwnerSecret)); r[g.ID] != "retry_later" {
		t.Fatalf("repeated revocation race: reasons = %v, want retry_later", r)
	}
	if n := calls.Load(); n != maxAuthRetries {
		t.Fatalf("attempts = %d, want %d", n, maxAuthRetries)
	}

	authAttemptHook.Store(nil)
	c2 := e.dial()
	if acc, _ := c2.groupAuth(g.ID, g.OwnerSecret)["accepted"].([]any); len(acc) != 1 {
		t.Fatal("credential not accepted once the race is over")
	}
}
