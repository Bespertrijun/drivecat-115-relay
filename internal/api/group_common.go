package api

// Shared plumbing for the group API (GROUPS_PROTOCOL.md §9.0): request
// decoding, ciphertext shape checks, member / handoff-token authentication,
// store error mapping and event broadcast. Handlers live in groups.go and
// group_posts.go; WebSocket group frames in ws_groups.go.
//
// Never log member_secret, invite_code, handoff_token, mac, bind codes or
// ciphertext: only ids, sizes, IPs and error classes.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Bespertrijun/drivecat-115-relay/internal/config"
	"github.com/Bespertrijun/drivecat-115-relay/internal/hub"
	"github.com/Bespertrijun/drivecat-115-relay/internal/ratelimit"
	"github.com/Bespertrijun/drivecat-115-relay/internal/store"
)

// Group error codes (GROUPS_PROTOCOL.md §11). Codes shared with dc115-v1
// (invalid_request, too_large, rate_limited, …) are declared in server.go.
const (
	errGroupCreateDisabled = "group_create_disabled"
	errInvalidCreateToken  = "invalid_create_token"
	errInvalidMemberSecret = "invalid_member_secret"
	errMemberPending       = "member_pending"
	errMemberKicked        = "member_kicked"
	errMemberLeft          = "member_left"
	errMemberRejected      = "member_rejected"
	errOwnerOnly           = "owner_only"
	errNotAuthor           = "not_author"
	errInvalidInvite       = "invalid_invite"
	errInvalidHandoff      = "invalid_handoff_token"
	errClockSkew           = "clock_skew"
	errGroupNotFound       = "group_not_found"
	errPostNotFound        = "post_not_found"
	errMemberNotFound      = "member_not_found"
	errInviteNotFound      = "invite_not_found"
	errAlreadyExists       = "already_exists"
	errVersionConflict     = "version_conflict"
	errNotPending          = "not_pending"
	errInvalidTarget       = "invalid_target"
	errOwnerCannotLeave    = "owner_cannot_leave"
	errGroupDissolved      = "group_dissolved"
	errTooManyPending      = "too_many_pending"
	errSeedOffline         = "seed_offline"
	errTargetOffline       = "target_offline"
	errCommandTimeout      = "command_timeout"
	// errMemberInactive: the caller authenticated, but was no longer an
	// active member when the write transaction re-checked it (P0-06).
	errMemberInactive = "member_inactive"
	// errBindCodeNotFound: DELETE …/bind-codes/{mid}?digest= removed nothing
	// (never registered, expired, replaced, already consumed, or the member
	// is no longer active) — the code must NOT be treated as bound (P0-04).
	errBindCodeNotFound = "bind_code_not_found"
)

const (
	groupMetaBodyLimit = 128 << 10 // POST /v1/groups and PATCH /v1/groups/{gid}
	maxActiveInvites   = 200
	handoffTTL         = 30 * 60      // seconds (sliding window per issue/refresh)
	handoffMaxTTL      = 24 * 60 * 60 // seconds (immutable hard ceiling for sliding renewal)
	bindCodeTTL        = 10 * 60      // seconds
	commandTimeout     = 15 * time.Second
	commandsPerMinute  = 30
	maxAvoidRefs       = 6
	maxSecretHeader    = 128 // member_secret is 43 chars; longer values are never valid
	maxHandoffToken    = 512
	handoffKeyName     = "handoff_hmac_key"

	postsPageDefault, postsPageMax   = 200, 500
	postsPageBytes                   = 2 << 20
	eventsPageDefault, eventsPageMax = 100, 500

	// GET …/bind-codes and GET …/members page sizes (2.18): bounded so a
	// response stays far below 4 MiB even with maximal ciphertexts.
	bindCodesPageDefault, bindCodesPageMax = 200, 500
	membersPageDefault, membersPageMax     = 200, 1000
	// Ciphertext byte budgets per page (base64 length): a page is cut once it
	// would exceed them, the first entry always fits. Keeps responses < 4 MiB
	// with maximal profiles (16 KiB → ~22 KiB) and bind codes (8 KiB → ~11 KiB).
	membersPageBytes   = 3 << 20
	bindCodesPageBytes = 3 << 20

	// memberBodyLimit fits a maximal 16 KiB sealed member profile after
	// base64 (~22 KiB) plus JSON framing (P2-01).
	memberBodyLimit = 32 << 10

	// smallReadTimeout bounds reading a small JSON body (2.18); large post
	// bodies keep their own createReadTimeout budget (extendForBigBody).
	smallReadTimeout = 15 * time.Second
)

// Decoded sealed-payload limits (GROUPS_PROTOCOL.md §4). Manifests use
// MAX_MANIFEST_BYTES.
const (
	sealProfile = 64 << 10
	sealMember  = 16 << 10
	sealCard    = 32 << 10
	sealCmd     = 16 << 10
	sealReply   = 16 << 10
	sealBind    = 8 << 10
)

// groupAPI holds the group-specific state of a Server.
type groupAPI struct {
	s          *Server
	gh         *hub.GroupHub
	handoffKey []byte

	createLimit    *ratelimit.Window // POST /v1/groups per IP
	postLimit      *ratelimit.Window // new posts per gid|member
	challengeLimit *ratelimit.Window // challenges + feedback per gid|member
	cmdLimit       *ratelimit.Window // remote commands per gid|owner
	authFails      *ratelimit.Window // bad credentials per gid|IP
}

// newGroupAPI builds the group layer. gh may be nil (one is created). The
// handoff_token HMAC key comes from GROUP_TOKEN_SECRET or, when unset, from
// relay_meta (generated once), so tokens survive a restart.
func newGroupAPI(s *Server, gh *hub.GroupHub) (*groupAPI, error) {
	if gh == nil {
		gh = hub.NewGroupHub(s.hub, hub.GroupOptions{
			MaxGroupsPerConn: s.cfg.MaxGroupsPerConn,
			MaxPostsPerConn:  s.cfg.MaxGroupPostsPerConn,
			Now:              s.now,
		})
	}
	key := []byte(string(s.cfg.GroupTokenSecret))
	if len(key) == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var err error
		key, err = s.store.MetaGetOrCreate(ctx, handoffKeyName, func() ([]byte, error) {
			b := make([]byte, 32)
			_, err := rand.Read(b)
			return b, err
		})
		if err != nil {
			return nil, fmt.Errorf("load handoff token key: %w", err)
		}
		if len(key) < 32 {
			return nil, errors.New("stored handoff token key is shorter than 32 bytes")
		}
	}
	cfg := s.cfg
	return &groupAPI{
		s:              s,
		gh:             gh,
		handoffKey:     key,
		createLimit:    ratelimit.NewWindow(cfg.RateGroupCreatePerHr, time.Hour, s.now),
		postLimit:      ratelimit.NewWindow(cfg.RateGroupPostPerHr, time.Hour, s.now),
		challengeLimit: ratelimit.NewWindow(cfg.RateGroupChallengePerHr, time.Hour, s.now),
		cmdLimit:       ratelimit.NewWindow(commandsPerMinute, time.Minute, s.now),
		authFails:      ratelimit.NewWindow(cfg.AuthFailPerHour, time.Hour, s.now),
	}, nil
}

// prune drops idle limiter state and expired Hub bookkeeping and retries
// owed group_resync frames (called from the janitor once a minute).
func (g *groupAPI) prune() {
	g.createLimit.Prune()
	g.postLimit.Prune()
	g.challengeLimit.Prune()
	g.cmdLimit.Prune()
	g.authFails.Prune()
	g.gh.Prune()
	g.gh.FlushResync()
}

func (g *groupAPI) postLimits() store.PostLimits {
	return store.PostLimits{
		MaxPosts:        g.s.cfg.MaxPostsPerGroup,
		MaxStorageBytes: g.s.cfg.MaxGroupStorageBytes,
		TombstoneTTL:    int64(g.s.cfg.GroupTombstoneTTL / time.Second),
	}
}

// ---- request helpers ----

// groupReqErr is a validation failure that maps straight to a response.
type groupReqErr struct {
	status    int
	code, msg string
}

func groupBadRequest(msg string) *groupReqErr {
	return &groupReqErr{status: http.StatusBadRequest, code: errInvalidRequest, msg: msg}
}

func (e *groupReqErr) write(w http.ResponseWriter) { writeError(w, e.status, e.code, e.msg) }

// readBody decodes exactly one JSON value of at most limit bytes into dst.
// Small bodies (limit <= groupMetaBodyLimit) get their own smallReadTimeout
// read deadline (2.18), so a slow-drip client cannot hold a handler (and the
// credentials it already verified) for the whole server read timeout. Large
// post bodies keep the createReadTimeout budget set by extendForBigBody.
func readBody(w http.ResponseWriter, r *http.Request, limit int64, dst any) bool {
	if r.ContentLength > limit {
		writeError(w, http.StatusRequestEntityTooLarge, errTooLarge, "request body too large")
		return false
	}
	if limit <= groupMetaBodyLimit {
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(smallReadTimeout))
	}
	if err := decodeJSON(http.MaxBytesReader(w, r.Body, limit), dst); err != nil {
		badBody(w, err)
		return false
	}
	return true
}

// readOptionalBody is readBody that also accepts an empty body.
func readOptionalBody(w http.ResponseWriter, r *http.Request, limit int64, dst any) bool {
	if r.ContentLength == 0 {
		return true
	}
	return readBody(w, r, limit, dst)
}

// decodeSealed validates a b64std sealed payload (0x01 || nonce || ct) of at
// most limit decoded bytes. Relay never sees or checks the plaintext.
func decodeSealed(field string, v *string, limit int) ([]byte, *groupReqErr) {
	if v == nil {
		return nil, groupBadRequest(field + " is required")
	}
	enc := *v
	if !isStdBase64(enc) {
		return nil, groupBadRequest(field + " must be padded standard base64")
	}
	if base64.StdEncoding.DecodedLen(len(enc))-paddingLen(enc) > limit {
		return nil, &groupReqErr{status: http.StatusRequestEntityTooLarge, code: errTooLarge, msg: field + " too large"}
	}
	b, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return nil, groupBadRequest(field + " is not valid base64")
	}
	if len(b) <= payloadMinLen || b[0] != 0x01 {
		return nil, groupBadRequest(field + " is not a sealed dc115-group-v1 payload")
	}
	return b, nil
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// queryInt reads an optional integer query parameter in lo..hi.
func queryInt(r *http.Request, name string, def, lo, hi int64) (int64, bool) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def, true
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < lo || n > hi {
		return 0, false
	}
	return n, true
}

// queryBool reads an optional true/false (1/0) query parameter.
func queryBool(r *http.Request, name string) (bool, bool) {
	switch r.URL.Query().Get(name) {
	case "", "false", "0":
		return false, true
	case "true", "1":
		return true, true
	}
	return false, false
}

// ---- GET …/posts full-snapshot cursor (2.2) ----
//
// next_cursor is "v1.<snapshot_ver>.<after>": the snapshot's upper
// change_ver bound and the change_ver to resume after. Clients treat it as
// opaque and pass it back as ?cursor=. It carries no secret: the store
// re-checks both bounds against the group's posts_ver.

const postCursorPrefix = "v1."

func formatPostCursor(snapVer, after int64) string {
	return postCursorPrefix + strconv.FormatInt(snapVer, 10) + "." + strconv.FormatInt(after, 10)
}

// parsePostCursor decodes a next_cursor value. Only canonical non-negative
// decimals (no sign, no leading zeros) with after <= snapVer are accepted.
func parsePostCursor(s string) (snapVer, after int64, ok bool) {
	if len(s) > 48 || !strings.HasPrefix(s, postCursorPrefix) {
		return 0, 0, false
	}
	snapTxt, afterTxt, found := strings.Cut(s[len(postCursorPrefix):], ".")
	if !found {
		return 0, 0, false
	}
	parse := func(t string) (int64, bool) {
		if t == "" || len(t) > 19 || (len(t) > 1 && t[0] == '0') {
			return 0, false
		}
		for i := 0; i < len(t); i++ {
			if t[i] < '0' || t[i] > '9' {
				return 0, false
			}
		}
		n, err := strconv.ParseInt(t, 10, 64)
		return n, err == nil
	}
	var ok1, ok2 bool
	if snapVer, ok1 = parse(snapTxt); !ok1 {
		return 0, 0, false
	}
	if after, ok2 = parse(afterTxt); !ok2 || after > snapVer {
		return 0, 0, false
	}
	return snapVer, after, true
}

const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// randomAlnum returns n uniformly random [A-Za-z0-9] characters.
func randomAlnum(n int) string {
	out := make([]byte, 0, n)
	var buf [32]byte
	for len(out) < n {
		_, _ = rand.Read(buf[:])
		for _, b := range buf {
			if b >= 248 { // 248 = 4*62: reject to keep the distribution uniform
				continue
			}
			out = append(out, alnum[b%62])
			if len(out) == n {
				break
			}
		}
	}
	return string(out)
}

func validAlnum(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(alnum, s[i]) < 0 {
			return false
		}
	}
	return true
}

// ---- group creation gate ----

// createAllowed enforces GROUP_CREATE_TOKEN / ALLOW_OPEN_GROUP_CREATE and
// the per-IP creation rate.
func (g *groupAPI) createAllowed(w http.ResponseWriter, r *http.Request) bool {
	if ok, retry := g.createLimit.Allow(ipFrom(r)); !ok {
		writeRetry(w, retry, errRateLimited, "too many groups created from this address")
		return false
	}
	switch g.s.cfg.GroupCreateMode() {
	case config.GroupCreateDisabled:
		writeError(w, http.StatusForbidden, errGroupCreateDisabled, "group creation is disabled on this relay")
		return false
	case config.GroupCreateToken:
		got := r.Header.Get("X-Group-Create-Token")
		want := string(g.s.cfg.GroupCreateToken)
		if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			g.s.log.Info("invalid group create token", "ip", ipFrom(r))
			writeError(w, http.StatusForbidden, errInvalidCreateToken, "")
			return false
		}
	}
	return true
}

// ---- authentication ----

// groupCaller is an authenticated request: the group and the calling member.
type groupCaller struct {
	group         *store.Group
	member        *store.Member
	handoffExp    int64
	handoffMaxExp int64
}

func (c *groupCaller) isOwner() bool { return c.member.Role == store.RoleOwner }

func failKey(gid string, r *http.Request) string { return gid + "|" + ipFrom(r) }

// loadGroup resolves {gid}: 404 group_not_found, 410 group_dissolved.
func (g *groupAPI) loadGroup(w http.ResponseWriter, r *http.Request) (*store.Group, bool) {
	gid := r.PathValue("gid")
	if !validShareID(gid) {
		writeError(w, http.StatusNotFound, errGroupNotFound, "")
		return nil, false
	}
	grp, err := g.s.store.GetGroup(r.Context(), gid, g.s.now().Unix())
	if g.storeErr(w, err, gid) {
		return nil, false
	}
	return grp, true
}

func (g *groupAPI) lockedOut(w http.ResponseWriter, r *http.Request, gid string) bool {
	if blocked, retry := g.authFails.Blocked(failKey(gid, r)); blocked {
		writeRetry(w, retry, errTooManyAttempts, "too many failed attempts for this group")
		return true
	}
	return false
}

// authFailed counts a bad credential against (gid, IP) and answers 403.
func (g *groupAPI) authFailed(w http.ResponseWriter, r *http.Request, gid, code string) {
	key := failKey(gid, r)
	g.authFails.Add(key)
	if blocked, _ := g.authFails.Blocked(key); blocked {
		g.s.log.Warn("group auth lockout engaged", "group_id", gid, "ip", ipFrom(r))
	} else {
		g.s.log.Info("invalid group credential", "group_id", gid, "ip", ipFrom(r), "error", code)
	}
	writeError(w, http.StatusForbidden, code, "")
}

// statusAllowed answers 403 for members who may not act (§9.0).
func statusAllowed(w http.ResponseWriter, m *store.Member, allowPending bool) bool {
	switch m.Status {
	case store.StatusActive:
		return true
	case store.StatusPending:
		if allowPending {
			return true
		}
		writeError(w, http.StatusForbidden, errMemberPending, "")
	case store.StatusKicked:
		writeError(w, http.StatusForbidden, errMemberKicked, "")
	case store.StatusLeft:
		writeError(w, http.StatusForbidden, errMemberLeft, "")
	case store.StatusRejected:
		writeError(w, http.StatusForbidden, errMemberRejected, "")
	default:
		writeError(w, http.StatusForbidden, errInvalidMemberSecret, "")
	}
	return false
}

// authMember authenticates X-Member-Secret for {gid}. Only active members
// pass, plus pending ones when allowPending (GET …/me).
func (g *groupAPI) authMember(w http.ResponseWriter, r *http.Request, allowPending bool) (*groupCaller, bool) {
	grp, ok := g.loadGroup(w, r)
	if !ok || g.lockedOut(w, r, grp.ID) {
		return nil, false
	}
	secret := r.Header.Get("X-Member-Secret")
	var m *store.Member
	if secret != "" && len(secret) <= maxSecretHeader {
		var err error
		m, err = g.s.store.MemberBySecret(r.Context(), grp.ID, hashSecret(secret))
		if err != nil && !errors.Is(err, store.ErrMemberNotFound) {
			g.storeErr(w, err, grp.ID)
			return nil, false
		}
	}
	if m == nil {
		g.authFailed(w, r, grp.ID, errInvalidMemberSecret)
		return nil, false
	}
	if !statusAllowed(w, m, allowPending) {
		return nil, false
	}
	g.touch(r.Context(), m)
	return &groupCaller{group: grp, member: m}, true
}

// authOwner is authMember for owner-only endpoints.
func (g *groupAPI) authOwner(w http.ResponseWriter, r *http.Request) (*groupCaller, bool) {
	c, ok := g.authMember(w, r, false)
	if ok && !c.isOwner() {
		writeError(w, http.StatusForbidden, errOwnerOnly, "")
		return nil, false
	}
	return c, ok
}

// authPostAccess authenticates the three single-post endpoints, which also
// accept X-Handoff-Token for {gid}/{pid} (GROUPS_PROTOCOL.md §8).
func (g *groupAPI) authPostAccess(w http.ResponseWriter, r *http.Request) (*groupCaller, bool) {
	tok := r.Header.Get("X-Handoff-Token")
	if tok == "" || r.Header.Get("X-Member-Secret") != "" {
		return g.authMember(w, r, false)
	}
	grp, ok := g.loadGroup(w, r)
	if !ok || g.lockedOut(w, r, grp.ID) {
		return nil, false
	}
	mid, exp, maxExp, authentic, valid := g.verifyHandoff(tok, grp.ID, r.PathValue("pid"), g.s.now().Unix())
	if !authentic {
		// Forged / malformed token: counts towards the (gid, IP) lockout.
		g.authFailed(w, r, grp.ID, errInvalidHandoff)
		return nil, false
	}
	var m *store.Member
	if valid {
		var err error
		m, err = g.s.store.GetMember(r.Context(), grp.ID, mid)
		if err != nil && !errors.Is(err, store.ErrMemberNotFound) {
			g.storeErr(w, err, grp.ID)
			return nil, false
		}
	}
	// Kicked / left members lose their tokens immediately; every failure
	// looks the same to the caller. An authentic token that merely expired
	// (or whose member was removed) is not a guess, so it does not count
	// towards the lockout: a userscript retrying many files with a stale
	// token must not lock the whole address out of the group.
	if m == nil || m.Status != store.StatusActive {
		writeError(w, http.StatusForbidden, errInvalidHandoff, "")
		return nil, false
	}
	return &groupCaller{group: grp, member: m, handoffExp: exp, handoffMaxExp: maxExp}, true
}

func (g *groupAPI) touch(ctx context.Context, m *store.Member) {
	if err := g.s.store.TouchMember(ctx, m.GroupID, m.ID, g.s.now().Unix()); err != nil && ctx.Err() == nil {
		g.s.log.Error("refresh member last_seen_at failed", "group_id", m.GroupID, "err", err)
	}
}

// ---- handoff_token (GROUPS_PROTOCOL.md §8.1) ----

type handoffPayload struct {
	G      string `json:"g"`
	P      string `json:"p"`
	M      string `json:"m"`
	Exp    int64  `json:"exp"`
	MaxExp int64  `json:"max_exp,omitempty"`
}

func (g *groupAPI) tokenMAC(payload []byte) []byte {
	m := hmac.New(sha256.New, g.handoffKey)
	m.Write(payload)
	return m.Sum(nil)
}

// signHandoff issues a stateless single-post token for member mid. When
// maxExp > 0, the token may be sliding-renewed via handoff-refresh up to
// maxExp (immutable ceiling); maxExp == 0 emits the legacy 4-field payload.
func (g *groupAPI) signHandoff(gid, pid, mid string, exp, maxExp int64) string {
	payload, _ := json.Marshal(handoffPayload{G: gid, P: pid, M: mid, Exp: exp, MaxExp: maxExp})
	return base64.RawURLEncoding.EncodeToString(payload) + "." + hex.EncodeToString(g.tokenMAC(payload))
}

// verifyHandoff checks format and HMAC (constant time) — authentic — and
// then expiry, hard ceiling and the path ids — valid — returning the member
// id, current exp and effective max_exp. The caller still checks the member is active.
func (g *groupAPI) verifyHandoff(tok, gid, pid string, now int64) (mid string, exp, maxExp int64, authentic, valid bool) {
	if len(tok) > maxHandoffToken {
		return "", 0, 0, false, false
	}
	payloadB64, macHex, found := strings.Cut(tok, ".")
	if !found || !isLowerHex(macHex, 64) {
		return "", 0, 0, false, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return "", 0, 0, false, false
	}
	got, _ := hex.DecodeString(macHex)
	if !hmac.Equal(got, g.tokenMAC(payload)) {
		return "", 0, 0, false, false
	}
	var p handoffPayload
	if json.Unmarshal(payload, &p) != nil || p.Exp <= now || p.G != gid || p.P != pid || !validShareID(p.M) {
		return "", 0, 0, true, false
	}
	effMax := p.MaxExp
	if effMax == 0 {
		// Legacy tokens without max_exp cannot be extended beyond exp.
		effMax = p.Exp
	}
	if effMax <= now || p.Exp > effMax {
		return "", 0, 0, true, false
	}
	return p.M, p.Exp, effMax, true, true
}

// ---- store errors ----

// storeErr writes the response for a store error; false when err is nil.
func (g *groupAPI) storeErr(w http.ResponseWriter, err error, gid string) bool {
	if err == nil {
		return false
	}
	for _, m := range []struct {
		err    error
		status int
		code   string
	}{
		{store.ErrGroupNotFound, http.StatusNotFound, errGroupNotFound},
		{store.ErrGroupDissolved, http.StatusGone, errGroupDissolved},
		{store.ErrMemberNotFound, http.StatusNotFound, errMemberNotFound},
		{store.ErrInviteNotFound, http.StatusNotFound, errInviteNotFound},
		{store.ErrPostNotFound, http.StatusNotFound, errPostNotFound},
		{store.ErrInvalidInvite, http.StatusForbidden, errInvalidInvite},
		{store.ErrNotAuthor, http.StatusForbidden, errNotAuthor},
		{store.ErrNotOwner, http.StatusForbidden, errOwnerOnly},
		{store.ErrActorInactive, http.StatusForbidden, errMemberInactive},
		{store.ErrBindCodeNotFound, http.StatusNotFound, errBindCodeNotFound},
		{store.ErrTooManyPending, http.StatusTooManyRequests, errTooManyPending},
		{store.ErrTooManyInvites, http.StatusTooManyRequests, errRateLimited},
		{store.ErrNotPending, http.StatusConflict, errNotPending},
		{store.ErrInvalidTarget, http.StatusConflict, errInvalidTarget},
		{store.ErrOwnerCannotLeave, http.StatusConflict, errOwnerCannotLeave},
		{store.ErrVersionConflict, http.StatusConflict, errVersionConflict},
		{store.ErrExists, http.StatusConflict, errAlreadyExists},
		{store.ErrPostTooLarge, http.StatusRequestEntityTooLarge, errTooLarge},
	} {
		if errors.Is(err, m.err) {
			msg := ""
			if m.err == store.ErrTooManyInvites {
				msg = "too many active invites in this group"
			}
			writeError(w, m.status, m.code, msg)
			return true
		}
	}
	g.s.log.Error("group store error", "group_id", gid, "err", err)
	writeError(w, http.StatusInternalServerError, errInternal, "")
	return true
}

// ---- events ----

type eventView struct {
	EventID   int64           `json:"event_id"`
	EventType string          `json:"event_type"`
	RefID     string          `json:"ref_id"`
	Meta      json.RawMessage `json:"meta"`
	CreatedAt int64           `json:"created_at"`
}

func viewEvent(ev *store.Event) eventView {
	meta := json.RawMessage(ev.Meta)
	if !json.Valid(meta) {
		meta = json.RawMessage("{}")
	}
	return eventView{EventID: ev.ID, EventType: ev.Type, RefID: ev.RefID, Meta: meta, CreatedAt: ev.CreatedAt}
}

// publish broadcasts committed events to the group's live connections
// (never blocking, never disconnecting a slow reader).
func (g *groupAPI) publish(evs ...*store.Event) {
	for _, ev := range evs {
		if ev == nil {
			continue
		}
		frame := mustMarshal(map[string]any{"type": "group_event", "group_id": ev.GroupID, "event": viewEvent(ev)})
		g.gh.Broadcast(ev.GroupID, ev.TargetRole, frame)
	}
}

// event records and broadcasts a standalone event after the main change
// committed. A failure is logged, not reported: the change itself stands.
func (g *groupAPI) event(ctx context.Context, gid, typ, role, ref string, meta map[string]any) {
	ev, err := g.s.store.AddEvent(context.WithoutCancel(ctx), gid, typ, role, ref, meta, g.s.now().Unix())
	if err != nil {
		g.s.log.Error("record group event failed", "group_id", gid, "event", typ, "err", err)
		return
	}
	g.publish(ev)
}

func mustMarshal(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
