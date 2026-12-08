package ratelimit

import (
	"sync"
	"testing"
	"time"

	"github.com/Bespertrijun/drivecat-115-relay/internal/clock"
)

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func TestBuckets(t *testing.T) {
	clk := clock.NewFake(t0)
	b := NewBuckets(15, 30, clk.Now)
	for i := 0; i < 30; i++ {
		if ok, _ := b.Allow("a"); !ok {
			t.Fatalf("request %d rejected within burst", i)
		}
	}
	ok, retry := b.Allow("a")
	if ok || retry <= 0 || retry > time.Second {
		t.Fatalf("31st: ok=%v retry=%v", ok, retry)
	}
	if ok, _ := b.Allow("b"); !ok {
		t.Fatal("keys must be independent")
	}
	clk.Advance(time.Second)
	for i := 0; i < 15; i++ {
		if ok, _ := b.Allow("a"); !ok {
			t.Fatalf("refill: request %d rejected", i)
		}
	}
	if ok, _ := b.Allow("a"); ok {
		t.Fatal("refill must be 15/s")
	}
	clk.Advance(time.Hour) // refill caps at burst
	n := 0
	for {
		if ok, _ := b.Allow("a"); !ok {
			break
		}
		n++
	}
	if n != 30 {
		t.Fatalf("burst after long idle = %d", n)
	}
	// Clock going backwards must not mint tokens.
	clk.Set(t0)
	if ok, _ := b.Allow("a"); ok {
		t.Fatal("backwards clock minted a token")
	}
	clk.Set(t0.Add(10 * time.Hour))
	b.Prune()
	if b.Len() != 0 {
		t.Fatalf("prune left %d buckets", b.Len())
	}
}

func TestBucket(t *testing.T) {
	clk := clock.NewFake(t0)
	b := NewBucket(1, 10, clk.Now)
	for i := 0; i < 10; i++ {
		if ok, _ := b.Allow(); !ok {
			t.Fatalf("token %d rejected within burst", i)
		}
	}
	ok, retry := b.Allow()
	if ok || retry <= 0 || retry > time.Second {
		t.Fatalf("11th: ok=%v retry=%v", ok, retry)
	}
	clk.Advance(time.Second)
	if ok, _ := b.Allow(); !ok {
		t.Fatal("refill must be 1/s")
	}
	if ok, _ := b.Allow(); ok {
		t.Fatal("only one token per second")
	}
	clk.Advance(time.Hour) // refill caps at burst
	n := 0
	for {
		if ok, _ := b.Allow(); !ok {
			break
		}
		n++
	}
	if n != 10 {
		t.Fatalf("burst after long idle = %d", n)
	}
	clk.Set(t0) // clock going backwards must not mint tokens
	if ok, _ := b.Allow(); ok {
		t.Fatal("backwards clock minted a token")
	}
}

func TestWindow(t *testing.T) {
	clk := clock.NewFake(t0)
	w := NewWindow(3, time.Hour, clk.Now)
	for i := 0; i < 3; i++ {
		if ok, _ := w.Allow("k"); !ok {
			t.Fatalf("event %d rejected", i)
		}
		clk.Advance(10 * time.Minute)
	}
	ok, retry := w.Allow("k")
	if ok || retry != 30*time.Minute {
		t.Fatalf("4th: ok=%v retry=%v", ok, retry)
	}
	clk.Set(t0.Add(time.Hour)) // first event slides out exactly at +1h
	if ok, _ := w.Allow("k"); !ok {
		t.Fatal("window did not slide")
	}
	if ok, _ := w.Allow("k"); ok {
		t.Fatal("limit not re-applied")
	}
}

func TestWindowBlockedAdd(t *testing.T) {
	clk := clock.NewFake(t0)
	w := NewWindow(2, time.Hour, clk.Now)
	if b, _ := w.Blocked("x"); b {
		t.Fatal("fresh key blocked")
	}
	w.Add("x")
	w.Add("x")
	if b, retry := w.Blocked("x"); !b || retry != time.Hour {
		t.Fatalf("blocked=%v retry=%v", b, retry)
	}
	w.Add("x") // stays bounded
	clk.Advance(2 * time.Hour)
	w.Prune()
	if w.Len() != 0 {
		t.Fatal("prune kept expired key")
	}
}

func TestCounter(t *testing.T) {
	c := NewCounter(2)
	if !c.Acquire("ip") || !c.Acquire("ip") || c.Acquire("ip") {
		t.Fatal("limit 2 not enforced")
	}
	if !c.Acquire("other") {
		t.Fatal("keys must be independent")
	}
	c.Release("ip")
	if c.Count("ip") != 1 || !c.Acquire("ip") {
		t.Fatal("release did not free a slot")
	}
	c.Release("ip")
	c.Release("ip")
	c.Release("ip") // extra release is harmless
	if c.Count("ip") != 0 {
		t.Fatal("count must not go negative")
	}
}

func TestConcurrentUse(t *testing.T) {
	// Each limiter must admit exactly its limit under concurrent use. They are
	// counted separately: combining them per call would make the result depend
	// on goroutine interleaving (one limiter may admit a call the other rejects).
	clk := clock.NewFake(t0)
	b := NewBuckets(1, 1000, clk.Now)
	w := NewWindow(1000, time.Hour, clk.Now)
	var wg sync.WaitGroup
	var mu sync.Mutex
	bucketAllowed, windowAllowed := 0, 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				ok1, _ := b.Allow("k")
				ok2, _ := w.Allow("k")
				mu.Lock()
				if ok1 {
					bucketAllowed++
				}
				if ok2 {
					windowAllowed++
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if bucketAllowed != 1000 || windowAllowed != 1000 {
		t.Fatalf("bucket allowed %d, window allowed %d, want 1000 each", bucketAllowed, windowAllowed)
	}
}
