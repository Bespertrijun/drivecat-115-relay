package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/Bespertrijun/drivecat-115-relay/internal/hub"
	"github.com/Bespertrijun/drivecat-115-relay/internal/ratelimit"
	"github.com/Bespertrijun/drivecat-115-relay/internal/store"
)

const rejectNotFound = "not_found_or_expired"

// rejectTooMany is used when a connection already claims the per-connection
// maximum (1000) of shares (PROTOCOL.md §5.2).
const rejectTooMany = "too_many_shares"

// maxRegisterShares is the per-frame limit of PROTOCOL.md §5. A larger
// register frame closes the connection with 1008.
const maxRegisterShares = 500

// register/unregister frames per connection: a token bucket of
// registerBurst refilling at registerPerSec. Each register frame is a SQLite
// write transaction plus an ack, so a client looping them could hog the
// write lock and flood its own send queue. A provider sends a few frames
// (≤500 shares each) on connect and then one per share create, pause,
// resume or revoke, which stays well inside the bucket. Exceeding it closes
// the connection with 1008; the provider reconnects and re-registers.
const (
	registerBurst  = 10
	registerPerSec = 1.0
)

// wsSession is one provider WebSocket connection.
type wsSession struct {
	s          *Server
	wc         *websocket.Conn
	conn       *hub.Conn
	log        *slog.Logger
	regLimit   *ratelimit.Bucket
	groupLimit *ratelimit.Bucket // group_auth / group_register / group_unregister

	// lastSeen is when the last inbound frame (data, ping or pong) arrived,
	// as nanoseconds since started (monotonic).
	started  time.Time
	lastSeen atomic.Int64

	closeOnce   sync.Once
	closeCode   websocket.StatusCode
	closeReason string
}

// kill records why the server is closing the connection and detaches it;
// the watcher goroutine then closes the socket.
func (ss *wsSession) kill(code websocket.StatusCode, reason string) {
	ss.closeOnce.Do(func() {
		ss.closeCode, ss.closeReason = code, reason
	})
	ss.s.hub.Detach(ss.conn)
}

// seen records inbound activity. Only frames received from the peer count;
// the server's own writes and pings do not.
func (ss *wsSession) seen() { ss.lastSeen.Store(int64(time.Since(ss.started))) }

// idleFor is how long ago the last inbound frame arrived.
func (ss *wsSession) idleFor() time.Duration {
	return time.Since(ss.started) - time.Duration(ss.lastSeen.Load())
}

// detached reports whether the connection is being closed (kill or shutdown).
func (ss *wsSession) detached() bool {
	select {
	case <-ss.conn.Done():
		return true
	default:
		return false
	}
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, "GET")
		return
	}
	ip := ipFrom(r)
	if !s.wsConns.Acquire(ip) {
		writeError(w, http.StatusTooManyRequests, errRateLimited, "too many WebSocket connections from this address")
		return
	}
	defer s.wsConns.Release(ip)
	s.wsWG.Add(1)
	defer s.wsWG.Done()

	ss := &wsSession{s: s, started: time.Now(), regLimit: ratelimit.NewBucket(registerPerSec, registerBurst, s.now),
		groupLimit: ratelimit.NewBucket(groupFramePerSec, groupFrameBurst, s.now)}
	wc, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		// Providers authenticate per share with owner_secret inside the
		// protocol, not with cookies, so cross-origin handshakes are harmless.
		InsecureSkipVerify: true,
		CompressionMode:    websocket.CompressionDisabled,
		OnPingReceived:     func(context.Context, []byte) bool { ss.seen(); return true },
		OnPongReceived:     func(context.Context, []byte) { ss.seen() },
	})
	if err != nil {
		s.log.Debug("websocket accept failed", "ip", ip, "err", err)
		return
	}
	wc.SetReadLimit(wsFrameLimit)
	ss.wc = wc

	conn, err := s.hub.Attach(ip)
	if err != nil {
		_ = wc.Close(websocket.StatusTryAgainLater, "server shutting down")
		return
	}
	ss.conn = conn
	ss.log = s.log.With("conn", conn.ID(), "ip", ip)
	ss.log.Info("provider connected")
	started := time.Now()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(4)
	go func() { defer wg.Done(); ss.writeLoop(ctx) }()
	go func() { defer wg.Done(); ss.pingLoop(ctx) }()
	go func() { defer wg.Done(); ss.idleLoop() }()
	go func() {
		defer wg.Done()
		<-conn.Done()
		code, reason := ss.closeStatus()
		_ = wc.Close(code, reason)
		cancel()
	}()

	readErr := ss.readLoop(ctx)
	ss.kill(websocket.StatusNormalClosure, "")
	wg.Wait()
	ss.log.Info("provider disconnected", "dur", time.Since(started).Round(time.Millisecond).String(),
		"status", int(websocket.CloseStatus(readErr)))
}

func (ss *wsSession) closeStatus() (websocket.StatusCode, string) {
	code, reason := websocket.StatusGoingAway, "server shutting down"
	ss.closeOnce.Do(func() {}) // freeze: no later kill may change it
	if ss.closeCode != 0 {
		code, reason = ss.closeCode, ss.closeReason
	}
	return code, reason
}

func (ss *wsSession) readLoop(ctx context.Context) error {
	for {
		typ, data, err := ss.wc.Read(ctx)
		if err != nil {
			return err
		}
		ss.seen()
		if ss.detached() {
			continue // being closed: drain until the socket closes, act on nothing
		}
		if typ != websocket.MessageText {
			ss.log.Debug("ignoring binary frame")
			continue
		}
		ss.handleFrame(ctx, data)
	}
}

func (ss *wsSession) writeLoop(ctx context.Context) {
	for {
		select {
		case <-ss.conn.Done():
			return
		case msg := <-ss.conn.Send():
			wctx, cancel := context.WithTimeout(ctx, ss.s.wsWriteTimeout)
			err := ss.wc.Write(wctx, websocket.MessageText, msg)
			cancel()
			if err != nil {
				ss.kill(websocket.StatusInternalError, "write failed")
				return
			}
		}
	}
}

// pingLoop sends a WebSocket ping every PingInterval. The pong is recorded
// by OnPongReceived; idleness is enforced separately by idleLoop.
func (ss *wsSession) pingLoop(ctx context.Context) {
	t := time.NewTicker(ss.s.pingInterval)
	defer t.Stop()
	for {
		select {
		case <-ss.conn.Done():
			return
		case <-t.C:
		}
		pctx, cancel := context.WithTimeout(ctx, ss.s.pingInterval)
		_ = ss.wc.Ping(pctx)
		cancel()
	}
}

// idleLoop disconnects the provider once no inbound frame arrived for
// IdleTimeout. It sleeps until the earliest moment the connection can be
// idle and re-checks then, so a silent peer is dropped IdleTimeout after its
// last frame (plus scheduling slack), independent of the ping period.
func (ss *wsSession) idleLoop() {
	t := time.NewTimer(ss.s.idleTimeout)
	defer t.Stop()
	for {
		select {
		case <-ss.conn.Done():
			return
		case <-t.C:
		}
		idle := ss.idleFor()
		if idle >= ss.s.idleTimeout {
			ss.log.Info("provider idle timeout")
			ss.kill(websocket.StatusPolicyViolation, "idle timeout")
			return
		}
		t.Reset(ss.s.idleTimeout - idle)
	}
}

// send queues a control-plane frame; a full queue means the client is not
// reading, so the connection is dropped.
func (ss *wsSession) send(v any) {
	b, _ := json.Marshal(v)
	if !ss.s.hub.Enqueue(ss.conn, b) {
		ss.kill(websocket.StatusPolicyViolation, "send queue full")
	}
}

func (ss *wsSession) handleFrame(ctx context.Context, data []byte) {
	var f map[string]json.RawMessage
	if err := json.Unmarshal(data, &f); err != nil || f == nil {
		ss.log.Debug("ignoring invalid frame", "len", len(data))
		return
	}
	typ, ok := rawString(f["type"])
	if !ok {
		ss.log.Debug("ignoring frame without type")
		return
	}
	switch typ {
	case "ping":
		ss.send(map[string]string{"type": "pong"})
	case "register", "unregister":
		if ok, _ := ss.regLimit.Allow(); !ok {
			ss.log.Warn("register/unregister rate limit exceeded")
			ss.kill(websocket.StatusPolicyViolation, "register rate limit exceeded")
			return
		}
		if typ == "register" {
			ss.handleRegister(ctx, f["shares"])
		} else {
			ss.handleUnregister(f["share_ids"])
		}
	case "challenge_result":
		ss.handleResult(f)
	default:
		if ss.handleGroupFrame(ctx, typ, f) {
			return
		}
		ss.log.Debug("ignoring unknown frame type", "type", truncateRunes(typ, 32))
	}
}

type rejectedShare struct {
	ShareID string `json:"share_id"`
	Reason  string `json:"reason"`
}

type registerAck struct {
	Type     string          `json:"type"`
	Accepted []string        `json:"accepted"`
	Rejected []rejectedShare `json:"rejected"`
}

func (ss *wsSession) handleRegister(ctx context.Context, raw json.RawMessage) {
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil || entries == nil {
		ss.log.Debug("ignoring register frame without shares array")
		return
	}
	if len(entries) > maxRegisterShares {
		ss.log.Warn("register frame over the per-frame share limit", "entries", len(entries))
		ss.kill(websocket.StatusPolicyViolation, "more than 500 shares in one register frame")
		return
	}
	ack := registerAck{Type: "register_ack", Accepted: []string{}, Rejected: []rejectedShare{}}
	seen := make(map[string]bool, len(entries))
	var claims []store.Claim
	for _, e := range entries {
		var ent map[string]json.RawMessage
		if json.Unmarshal(e, &ent) != nil {
			continue
		}
		// Entries whose share_id is missing or not a well-formed id (12
		// [A-Za-z0-9] characters, as issued by POST /v1/shares) are skipped
		// silently: they cannot name a share, and echoing client-chosen
		// strings back would make register_ack an amplifier. Every id in the
		// ack is therefore a 12-character id taken from the request.
		id, ok := rawString(ent["share_id"])
		if !ok || !validShareID(id) || seen[id] {
			continue
		}
		seen[id] = true
		secret, _ := rawString(ent["owner_secret"])
		if secret == "" {
			ack.Rejected = append(ack.Rejected, rejectedShare{ShareID: id, Reason: rejectNotFound})
			continue
		}
		claims = append(claims, store.Claim{ShareID: id, OwnerSecretHash: hashSecret(secret)})
	}

	valid, err := ss.s.store.VerifyClaims(ctx, claims, ss.s.now().Unix())
	if err != nil {
		if ctx.Err() == nil {
			// Do not answer "rejected" for a transient database error: the
			// provider would wrongly drop its shares. It reconnects instead.
			ss.log.Error("register: database error", "err", err)
			ss.kill(websocket.StatusInternalError, "temporary server error")
		}
		return
	}
	var ids []string
	for _, c := range claims {
		if valid[c.ShareID] {
			ids = append(ids, c.ShareID)
		} else {
			ack.Rejected = append(ack.Rejected, rejectedShare{ShareID: c.ShareID, Reason: rejectNotFound})
		}
	}
	accepted, overLimit := ss.s.hub.Claim(ss.conn, ids)
	ack.Accepted = append(ack.Accepted, accepted...)
	for _, id := range overLimit {
		ack.Rejected = append(ack.Rejected, rejectedShare{ShareID: id, Reason: rejectTooMany})
	}
	ss.log.Info("register", "accepted", len(ack.Accepted), "rejected", len(ack.Rejected),
		"claimed_total", ss.s.hub.SharesOf(ss.conn))
	ss.send(ack)
}

func (ss *wsSession) handleUnregister(raw json.RawMessage) {
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil {
		ss.log.Debug("ignoring unregister frame without share_ids array")
		return
	}
	ids := make([]string, 0, len(entries))
	for _, e := range entries {
		if id, ok := rawString(e); ok {
			ids = append(ids, id)
		}
	}
	ss.s.hub.Release(ss.conn, ids)
	ss.log.Debug("unregister", "count", len(ids))
}

func (ss *wsSession) handleResult(f map[string]json.RawMessage) {
	reqID, ok := rawString(f["req_id"])
	if !ok {
		ss.log.Debug("ignoring challenge_result without req_id")
		return
	}
	if !ss.s.hub.Deliver(ss.conn, reqID, parseResult(f)) {
		ss.log.Debug("ignoring challenge_result for unknown req_id")
	}
}

// parseResult validates a challenge_result frame (PROTOCOL.md §5.5).
func parseResult(f map[string]json.RawMessage) hub.Result {
	okVal, isBool := rawBool(f["ok"])
	if !isBool {
		return hub.Result{Malformed: true}
	}
	if okVal {
		sha, isStr := rawString(f["sha1"])
		if !isStr || !isLowerHex(sha, 40) {
			return hub.Result{Malformed: true}
		}
		return hub.Result{OK: true, SHA1: sha}
	}
	code, isStr := rawString(f["code"])
	if !isStr {
		return hub.Result{Malformed: true}
	}
	msg, _ := rawString(f["message"])
	return hub.Result{Code: code, Message: msg}
}

// rawString decodes a JSON string (rejecting null and other types).
func rawString(r json.RawMessage) (string, bool) {
	r = bytes.TrimSpace(r)
	if len(r) == 0 || r[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(r, &s); err != nil {
		return "", false
	}
	return s, true
}

// rawBool decodes a JSON boolean (rejecting null and other types).
func rawBool(r json.RawMessage) (bool, bool) {
	switch string(bytes.TrimSpace(r)) {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return false, false
}
