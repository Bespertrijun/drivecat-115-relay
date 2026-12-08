// Package ratelimit implements the limiters used by the Relay:
// token buckets (API requests per IP, register frames per WebSocket
// connection), sliding-window logs (share creation, failed
// auth attempts) and concurrent-connection counters (WebSocket per IP).
//
// All limiters take an injectable clock and are safe for concurrent use.
package ratelimit

import (
	"math"
	"sync"
	"time"

	"github.com/Bespertrijun/drivecat-115-relay/internal/clock"
)

// Buckets is a set of token buckets keyed by string (normally a client IP).
type Buckets struct {
	mu    sync.Mutex
	rate  float64 // tokens per second
	burst float64
	now   clock.Func
	m     map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

// NewBuckets creates token buckets refilling at rate tokens/s up to burst.
func NewBuckets(rate float64, burst int, now clock.Func) *Buckets {
	return &Buckets{rate: rate, burst: float64(burst), now: now, m: make(map[string]*bucket)}
}

// Allow takes one token for key. When none is available it returns false and
// the time until the next token.
func (b *Buckets) Allow(key string) (bool, time.Duration) {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	bk, ok := b.m[key]
	if !ok {
		bk = &bucket{tokens: b.burst, last: now}
		b.m[key] = bk
	}
	return bk.take(now, b.rate, b.burst)
}

// take refills the bucket up to now and takes one token if available;
// otherwise it returns the time until the next token.
func (bk *bucket) take(now time.Time, rate, burst float64) (bool, time.Duration) {
	if elapsed := now.Sub(bk.last).Seconds(); elapsed > 0 {
		bk.tokens = math.Min(burst, bk.tokens+elapsed*rate)
	}
	bk.last = now
	if bk.tokens >= 1 {
		bk.tokens--
		return true, 0
	}
	wait := time.Duration((1 - bk.tokens) / rate * float64(time.Second))
	return false, wait
}

// Bucket is a single token bucket, for limits scoped to one object (such as
// a WebSocket connection) rather than keyed by client address.
type Bucket struct {
	mu    sync.Mutex
	rate  float64
	burst float64
	now   clock.Func
	b     bucket
}

// NewBucket creates a full token bucket refilling at rate tokens/s up to burst.
func NewBucket(rate float64, burst int, now clock.Func) *Bucket {
	return &Bucket{rate: rate, burst: float64(burst), now: now, b: bucket{tokens: float64(burst), last: now()}}
}

// Allow takes one token. When none is available it returns false and the
// time until the next token.
func (b *Bucket) Allow() (bool, time.Duration) {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.take(now, b.rate, b.burst)
}

// Prune forgets buckets that have refilled completely (they are equivalent
// to a fresh bucket).
func (b *Buckets) Prune() {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, bk := range b.m {
		if bk.tokens+now.Sub(bk.last).Seconds()*b.rate >= b.burst {
			delete(b.m, k)
		}
	}
}

// Len returns the number of tracked keys.
func (b *Buckets) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.m)
}

// Window is a sliding-window event log: at most limit events per key within
// any window-long interval. Memory per key is bounded by limit.
type Window struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	now    clock.Func
	m      map[string][]time.Time
}

// NewWindow creates a sliding-window limiter.
func NewWindow(limit int, window time.Duration, now clock.Func) *Window {
	return &Window{limit: limit, window: window, now: now, m: make(map[string][]time.Time)}
}

// live drops events that slid out of the window. Caller holds w.mu.
func (w *Window) live(key string, now time.Time) []time.Time {
	ev := w.m[key]
	cut := 0
	for cut < len(ev) && !ev[cut].After(now.Add(-w.window)) {
		cut++
	}
	if cut > 0 {
		ev = append(ev[:0], ev[cut:]...)
		if len(ev) == 0 {
			delete(w.m, key)
			return nil
		}
		w.m[key] = ev
	}
	return ev
}

// retryAfter is how long until the oldest event leaves the window.
func (w *Window) retryAfter(ev []time.Time, now time.Time) time.Duration {
	return max(ev[0].Add(w.window).Sub(now), time.Second)
}

// Allow records an event for key if the limit is not reached yet.
func (w *Window) Allow(key string) (bool, time.Duration) {
	now := w.now()
	w.mu.Lock()
	defer w.mu.Unlock()
	ev := w.live(key, now)
	if len(ev) >= w.limit {
		return false, w.retryAfter(ev, now)
	}
	w.m[key] = append(ev, now)
	return true, 0
}

// Blocked reports whether key has reached the limit, without recording.
func (w *Window) Blocked(key string) (bool, time.Duration) {
	now := w.now()
	w.mu.Lock()
	defer w.mu.Unlock()
	ev := w.live(key, now)
	if len(ev) >= w.limit {
		return true, w.retryAfter(ev, now)
	}
	return false, 0
}

// Add records an event for key unconditionally (keeps at most limit entries).
func (w *Window) Add(key string) {
	now := w.now()
	w.mu.Lock()
	defer w.mu.Unlock()
	ev := w.live(key, now)
	if len(ev) >= w.limit {
		ev = ev[1:]
	}
	w.m[key] = append(ev, now)
}

// Prune forgets keys whose events all left the window.
func (w *Window) Prune() {
	now := w.now()
	w.mu.Lock()
	defer w.mu.Unlock()
	for k := range w.m {
		w.live(k, now)
	}
}

// Len returns the number of tracked keys.
func (w *Window) Len() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.m)
}

// Counter limits concurrent holders per key (e.g. WebSocket connections per IP).
type Counter struct {
	mu  sync.Mutex
	max int
	m   map[string]int
}

// NewCounter creates a counter allowing max concurrent holders per key.
func NewCounter(max int) *Counter { return &Counter{max: max, m: make(map[string]int)} }

// Acquire takes a slot for key; false when the key is at its limit.
func (c *Counter) Acquire(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m[key] >= c.max {
		return false
	}
	c.m[key]++
	return true
}

// Release frees a slot taken by Acquire.
func (c *Counter) Release(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m[key] <= 1 {
		delete(c.m, key)
		return
	}
	c.m[key]--
}

// Count returns the slots currently held for key.
func (c *Counter) Count(key string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[key]
}
