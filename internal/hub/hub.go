// Package hub tracks provider connections, the share_id → providers routing
// table and in-flight challenges. It is transport-agnostic: the WebSocket
// layer drains Conn.Send() and closes the socket when Conn.Done() fires.
package hub

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"
)

// Errors returned by Hub.Challenge.
var (
	ErrOffline      = errors.New("no provider online for share") // → 503 share_offline
	ErrProviderBusy = errors.New("provider busy")                // → 429 provider_busy
	ErrTimeout      = errors.New("challenge timed out")          // → 504 challenge_timeout
	ErrProviderGone = errors.New("provider disconnected")        // → 504 challenge_timeout
	ErrClosed       = errors.New("hub closed")                   // Attach after Close
)

// DefaultMaxSharesPerConn is the per-connection claim limit from PROTOCOL.md §5.
const DefaultMaxSharesPerConn = 1000

// DefaultSendQueue is the per-connection outbound frame buffer.
const DefaultSendQueue = 256

// DefaultMaxPendingPerConn caps the challenges in flight on one provider
// connection. A provider answers at most 20 concurrently (PROTOCOL.md §5.6);
// the cap keeps link holders from parking unbounded waiting requests (and
// frames) against a slow provider.
const DefaultMaxPendingPerConn = 32

// Challenge is the request forwarded to a provider (PROTOCOL.md §5.4).
type Challenge struct {
	ShareID string
	ItemID  string
	Start   int64
	End     int64
	TS      int64
	MAC     string
}

// Result is a provider's challenge_result, already parsed by the transport.
// Malformed is set when the frame did not follow §5.5.
type Result struct {
	OK        bool
	SHA1      string
	Code      string
	Message   string
	Malformed bool
}

// Options configures a Hub.
type Options struct {
	MaxSharesPerConn  int
	SendQueue         int
	MaxPendingPerConn int // in-flight challenges per connection (default 32)
}

// Hub is safe for concurrent use.
type Hub struct {
	maxShares  int
	sendQueue  int
	maxPending int

	mu      sync.Mutex
	closed  bool
	nextID  uint64
	conns   map[*Conn]struct{}
	routes  map[string]*route
	pending map[string]*pendingReq
}

type route struct {
	conns []*Conn
	next  int
}

type pendingReq struct {
	conn *Conn
	ch   chan pendingOutcome // buffered(1); written once, under Hub.mu
}

type pendingOutcome struct {
	res Result
	err error
}

// Conn is one provider connection.
type Conn struct {
	id   uint64
	ip   string
	send chan []byte
	done chan struct{}

	// guarded by Hub.mu
	detached bool
	shares   map[string]struct{}
	pending  map[string]struct{}
}

// ID is a process-unique connection id (for logs).
func (c *Conn) ID() uint64 { return c.id }

// IP is the client address the connection was attached with.
func (c *Conn) IP() string { return c.ip }

// Send yields frames the transport must write, in order.
func (c *Conn) Send() <-chan []byte { return c.send }

// Done is closed once the connection is detached from the hub.
func (c *Conn) Done() <-chan struct{} { return c.done }

// New creates a Hub.
func New(opts Options) *Hub {
	if opts.MaxSharesPerConn <= 0 {
		opts.MaxSharesPerConn = DefaultMaxSharesPerConn
	}
	if opts.SendQueue <= 0 {
		opts.SendQueue = DefaultSendQueue
	}
	if opts.MaxPendingPerConn <= 0 {
		opts.MaxPendingPerConn = DefaultMaxPendingPerConn
	}
	return &Hub{
		maxShares:  opts.MaxSharesPerConn,
		sendQueue:  opts.SendQueue,
		maxPending: opts.MaxPendingPerConn,
		conns:      make(map[*Conn]struct{}),
		routes:     make(map[string]*route),
		pending:    make(map[string]*pendingReq),
	}
}

// Attach registers a new provider connection.
func (h *Hub) Attach(ip string) (*Conn, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, ErrClosed
	}
	h.nextID++
	c := &Conn{
		id:      h.nextID,
		ip:      ip,
		send:    make(chan []byte, h.sendQueue),
		done:    make(chan struct{}),
		shares:  make(map[string]struct{}),
		pending: make(map[string]struct{}),
	}
	h.conns[c] = struct{}{}
	return c, nil
}

// Detach removes the connection and all its routes, fails its in-flight
// challenges with ErrProviderGone and closes Done(). Idempotent.
func (h *Hub) Detach(c *Conn) {
	h.mu.Lock()
	if c.detached {
		h.mu.Unlock()
		return
	}
	c.detached = true
	delete(h.conns, c)
	for id := range c.shares {
		h.removeRouteLocked(id, c)
	}
	c.shares = nil
	for reqID := range c.pending {
		if p, ok := h.pending[reqID]; ok {
			delete(h.pending, reqID)
			p.ch <- pendingOutcome{err: ErrProviderGone}
		}
	}
	c.pending = nil
	h.mu.Unlock()
	close(c.done)
}

// Close detaches every connection and refuses new ones.
func (h *Hub) Close() {
	h.mu.Lock()
	h.closed = true
	conns := make([]*Conn, 0, len(h.conns))
	for c := range h.conns {
		conns = append(conns, c)
	}
	h.mu.Unlock()
	for _, c := range conns {
		h.Detach(c)
	}
}

// Claim adds c as a provider for the given (already verified) share ids.
// Ids beyond the per-connection limit are returned in overLimit.
func (h *Hub) Claim(c *Conn, ids []string) (accepted, overLimit []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if c.detached {
		return nil, nil
	}
	for _, id := range ids {
		if _, ok := c.shares[id]; ok {
			accepted = append(accepted, id)
			continue
		}
		if len(c.shares) >= h.maxShares {
			overLimit = append(overLimit, id)
			continue
		}
		c.shares[id] = struct{}{}
		r := h.routes[id]
		if r == nil {
			r = &route{}
			h.routes[id] = r
		}
		r.conns = append(r.conns, c)
		accepted = append(accepted, id)
	}
	return accepted, overLimit
}

// Release removes c as a provider for the given share ids.
func (h *Hub) Release(c *Conn, ids []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if c.detached {
		return
	}
	for _, id := range ids {
		if _, ok := c.shares[id]; ok {
			delete(c.shares, id)
			h.removeRouteLocked(id, c)
		}
	}
}

// DropShares removes all provider routes for the given shares (after DELETE
// or GC). Connections stay open; in-flight challenges are left to finish.
func (h *Hub) DropShares(ids ...string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, id := range ids {
		r := h.routes[id]
		if r == nil {
			continue
		}
		for _, c := range r.conns {
			delete(c.shares, id)
		}
		delete(h.routes, id)
	}
}

func (h *Hub) removeRouteLocked(id string, c *Conn) {
	r := h.routes[id]
	if r == nil {
		return
	}
	if i := slices.Index(r.conns, c); i >= 0 {
		r.conns = slices.Delete(r.conns, i, i+1)
	}
	if len(r.conns) == 0 {
		delete(h.routes, id)
	}
}

// Online returns the number of providers currently claiming the share.
func (h *Hub) Online(id string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	if r := h.routes[id]; r != nil {
		return len(r.conns)
	}
	return 0
}

// OnlineShareIDs returns every share id with at least one provider.
func (h *Hub) OnlineShareIDs() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	ids := make([]string, 0, len(h.routes))
	for id := range h.routes {
		ids = append(ids, id)
	}
	return ids
}

// ConnCount returns the number of attached connections.
func (h *Hub) ConnCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.conns)
}

// SharesOf returns how many shares c currently claims.
func (h *Hub) SharesOf(c *Conn) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(c.shares)
}

// Enqueue queues a frame for c without blocking. It returns false when the
// connection is gone or its queue is full.
func (h *Hub) Enqueue(c *Conn, frame []byte) bool {
	select {
	case <-c.done:
		return false
	default:
	}
	select {
	case c.send <- frame:
		return true
	default:
		return false
	}
}

type challengeFrame struct {
	Type    string `json:"type"`
	ReqID   string `json:"req_id"`
	ShareID string `json:"share_id"`
	ItemID  string `json:"item_id"`
	Start   int64  `json:"start"`
	End     int64  `json:"end"`
	TS      int64  `json:"ts"`
	MAC     string `json:"mac"`
}

// Challenge forwards ch to one provider of the share (round-robin, skipping
// providers that already have MaxPendingPerConn challenges in flight) and
// waits for its result, the timeout, provider disconnect or ctx
// cancellation. It fails with ErrProviderBusy when every provider is
// saturated or the chosen one's send queue is full.
func (h *Hub) Challenge(ctx context.Context, ch Challenge, timeout time.Duration) (Result, error) {
	reqID := newReqID()
	p := &pendingReq{ch: make(chan pendingOutcome, 1)}

	h.mu.Lock()
	r := h.routes[ch.ShareID]
	if r == nil || len(r.conns) == 0 {
		h.mu.Unlock()
		return Result{}, ErrOffline
	}
	c := h.pickLocked(r)
	if c == nil {
		h.mu.Unlock()
		return Result{}, ErrProviderBusy
	}
	p.conn = c
	h.pending[reqID] = p
	c.pending[reqID] = struct{}{}
	h.mu.Unlock()

	frame, _ := json.Marshal(challengeFrame{
		Type: "challenge", ReqID: reqID, ShareID: ch.ShareID, ItemID: ch.ItemID,
		Start: ch.Start, End: ch.End, TS: ch.TS, MAC: ch.MAC,
	})
	if !h.Enqueue(c, frame) {
		if h.cancelPending(reqID) {
			return Result{}, ErrProviderBusy
		}
		return h.outcome(p) // detached concurrently
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case out := <-p.ch:
		return out.res, out.err
	case <-timer.C:
		if h.cancelPending(reqID) {
			return Result{}, ErrTimeout
		}
		return h.outcome(p)
	case <-ctx.Done():
		if h.cancelPending(reqID) {
			return Result{}, ctx.Err()
		}
		return h.outcome(p)
	}
}

// pickLocked returns the next provider of r in round-robin order that has
// fewer than maxPending challenges in flight, or nil if all are saturated.
// Caller holds h.mu.
func (h *Hub) pickLocked(r *route) *Conn {
	n := len(r.conns)
	for i := range n {
		idx := (r.next + i) % n
		if c := r.conns[idx]; len(c.pending) < h.maxPending {
			r.next = (idx + 1) % n
			return c
		}
	}
	return nil
}

// outcome reads a result that was delivered while we were cancelling.
func (h *Hub) outcome(p *pendingReq) (Result, error) {
	out := <-p.ch
	return out.res, out.err
}

// cancelPending removes a pending request; false if it was already resolved.
func (h *Hub) cancelPending(reqID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	p, ok := h.pending[reqID]
	if !ok {
		return false
	}
	delete(h.pending, reqID)
	if p.conn.pending != nil {
		delete(p.conn.pending, reqID)
	}
	return true
}

// Deliver hands a challenge_result from c to the waiting request. Unknown
// req_ids and replies from a connection other than the target are ignored;
// the return value reports whether the result was accepted.
func (h *Hub) Deliver(c *Conn, reqID string, res Result) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	p, ok := h.pending[reqID]
	if !ok || p.conn != c {
		return false
	}
	delete(h.pending, reqID)
	delete(c.pending, reqID)
	p.ch <- pendingOutcome{res: res}
	return true
}

// PendingCount returns the number of in-flight challenges.
func (h *Hub) PendingCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.pending)
}

func newReqID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
