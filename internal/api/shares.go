package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/Bespertrijun/drivecat-115-relay/internal/hub"
	"github.com/Bespertrijun/drivecat-115-relay/internal/store"
)

const (
	minTTL = 3600
	maxTTL = 2592000
	// payloadMinLen: version byte + 12-byte nonce + 16-byte GCM tag; the
	// payload must be strictly longer (gzip output is never empty).
	payloadMinLen = 1 + 12 + 16
	// createReadTimeout bounds reading the POST /v1/shares body.
	createReadTimeout = 60 * time.Second
)

// ---- routing (method dispatch with JSON 405s) ----

func (s *Server) routeShares(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	s.handleCreate(w, r)
}

func (s *Server) routeShare(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.handleGetManifest(w, r)
	case http.MethodDelete:
		s.handleDelete(w, r)
	default:
		methodNotAllowed(w, "GET, DELETE")
	}
}

func (s *Server) routeMeta(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, "GET")
		return
	}
	s.handleMeta(w, r)
}

func (s *Server) routeChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	s.handleChallenge(w, r)
}

// ---- POST /v1/shares ----

type createRequest struct {
	EncryptedManifest *string `json:"encrypted_manifest"`
	AuthToken         *string `json:"auth_token"`
	TTLSeconds        *int64  `json:"ttl_seconds"`
	HasPwd            *bool   `json:"has_pwd"`
}

type createResponse struct {
	ShareID     string `json:"share_id"`
	OwnerSecret string `json:"owner_secret"`
	ExpireAt    *int64 `json:"expire_at"`
}

func (s *Server) handleCreate(w http.ResponseWriter, r *http.Request) {
	limit := s.cfg.CreateBodyLimit()
	if r.ContentLength > limit {
		writeError(w, http.StatusRequestEntityTooLarge, errTooLarge, "request body too large")
		return
	}
	// The body (up to ~3 MiB) may take a while to arrive; the response must
	// still be writable after the whole read window.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(createReadTimeout))
	_ = rc.SetWriteDeadline(time.Now().Add(createReadTimeout + s.writeTimeout))

	var req createRequest
	if err := decodeJSON(http.MaxBytesReader(w, r.Body, limit), &req); err != nil {
		badBody(w, err)
		return
	}
	if req.EncryptedManifest == nil || req.AuthToken == nil || req.TTLSeconds == nil {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "encrypted_manifest, auth_token and ttl_seconds are required")
		return
	}
	if !isLowerHex(*req.AuthToken, 64) {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "auth_token must be 64 lowercase hex characters")
		return
	}
	ttl := *req.TTLSeconds
	if ttl != 0 && (ttl < minTTL || ttl > maxTTL) {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "ttl_seconds must be 0 or between 3600 and 2592000")
		return
	}
	enc := *req.EncryptedManifest
	if !isStdBase64(enc) {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "encrypted_manifest must be padded standard base64")
		return
	}
	if base64.StdEncoding.DecodedLen(len(enc))-paddingLen(enc) > s.cfg.MaxManifestBytes {
		writeError(w, http.StatusRequestEntityTooLarge, errTooLarge, "encrypted_manifest too large")
		return
	}
	payload, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "encrypted_manifest is not valid base64")
		return
	}
	if len(payload) <= payloadMinLen || payload[0] != 0x01 {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "encrypted_manifest is not a dc115-v1 payload")
		return
	}

	now := s.now().Unix()
	var expireAt *int64
	if ttl > 0 {
		v := now + ttl
		expireAt = &v
	}
	ownerSecret := randomB64URL(32)
	sh := &store.Share{
		OwnerSecretHash:   hashSecret(ownerSecret),
		AuthToken:         *req.AuthToken,
		EncryptedManifest: payload,
		HasPwd:            req.HasPwd != nil && *req.HasPwd,
		CreatedAt:         now,
		ExpireAt:          expireAt,
		LastActiveAt:      now,
	}
	for attempt := 0; ; attempt++ {
		sh.ID = newShareID()
		err = s.store.Create(r.Context(), sh)
		if !errors.Is(err, store.ErrExists) || attempt >= 4 {
			break
		}
	}
	if err != nil {
		s.log.Error("create share failed", "err", err)
		writeError(w, http.StatusInternalServerError, errInternal, "")
		return
	}
	s.log.Info("share created", "share_id", sh.ID, "manifest_size", len(payload), "ttl", ttl, "has_pwd", sh.HasPwd, "ip", ipFrom(r))
	writeJSON(w, http.StatusCreated, createResponse{ShareID: sh.ID, OwnerSecret: ownerSecret, ExpireAt: expireAt})
}

// ---- DELETE /v1/shares/{id} ----

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	secret := r.Header.Get("X-Owner-Secret")
	if !validShareID(id) || secret == "" {
		writeError(w, http.StatusNotFound, errShareNotFound, "")
		return
	}
	err := s.store.Delete(r.Context(), id, hashSecret(secret), s.now().Unix())
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, errShareNotFound, "")
		return
	}
	if err != nil {
		s.log.Error("delete share failed", "share_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, errInternal, "")
		return
	}
	s.hub.DropShares(id)
	s.log.Info("share deleted", "share_id", id)
	w.WriteHeader(http.StatusNoContent)
}

// ---- GET /v1/shares/{id}/meta ----

type metaResponse struct {
	ShareID         string `json:"share_id"`
	HasPwd          bool   `json:"has_pwd"`
	Online          bool   `json:"online"`
	OnlineProviders int    `json:"online_providers"`
	CreatedAt       int64  `json:"created_at"`
	ExpireAt        *int64 `json:"expire_at"`
}

func (s *Server) handleMeta(w http.ResponseWriter, r *http.Request) {
	sh, ok := s.lookup(w, r, false)
	if !ok {
		return
	}
	n := s.hub.Online(sh.ID)
	writeJSON(w, http.StatusOK, metaResponse{
		ShareID: sh.ID, HasPwd: sh.HasPwd, Online: n > 0, OnlineProviders: n,
		CreatedAt: sh.CreatedAt, ExpireAt: sh.ExpireAt,
	})
}

// ---- GET /v1/shares/{id} ----

type manifestResponse struct {
	ShareID           string `json:"share_id"`
	EncryptedManifest string `json:"encrypted_manifest"`
	HasPwd            bool   `json:"has_pwd"`
	Online            bool   `json:"online"`
	OnlineProviders   int    `json:"online_providers"`
	ExpireAt          *int64 `json:"expire_at"`
}

func (s *Server) handleGetManifest(w http.ResponseWriter, r *http.Request) {
	sh, ok := s.lookup(w, r, false)
	if !ok || !s.authorize(w, r, sh) {
		return
	}
	now := s.now().Unix()
	full, err := s.store.Get(r.Context(), sh.ID, now, true)
	if s.storeErr(w, err, sh.ID) {
		return
	}
	s.touch(r.Context(), sh.ID, now)
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(60 * time.Second))
	n := s.hub.Online(sh.ID)
	writeJSON(w, http.StatusOK, manifestResponse{
		ShareID: sh.ID, EncryptedManifest: base64.StdEncoding.EncodeToString(full.EncryptedManifest),
		HasPwd: full.HasPwd, Online: n > 0, OnlineProviders: n, ExpireAt: full.ExpireAt,
	})
}

// ---- POST /v1/shares/{id}/challenge ----

type challengeRequest struct {
	ItemID *string `json:"item_id"`
	Start  *int64  `json:"start"`
	End    *int64  `json:"end"`
	TS     *int64  `json:"ts"`
	MAC    *string `json:"mac"`
}

func (s *Server) handleChallenge(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength > smallBodyLimit {
		writeError(w, http.StatusRequestEntityTooLarge, errTooLarge, "request body too large")
		return
	}
	sh, ok := s.lookup(w, r, false)
	if !ok || !s.authorize(w, r, sh) {
		return
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(15 * time.Second))
	var req challengeRequest
	if err := decodeJSON(http.MaxBytesReader(w, r.Body, smallBodyLimit), &req); err != nil {
		badBody(w, err)
		return
	}
	if req.ItemID == nil || req.Start == nil || req.End == nil || req.TS == nil || req.MAC == nil {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "item_id, start, end, ts and mac are required")
		return
	}
	if n := utf8.RuneCountInString(*req.ItemID); n < 1 || n > 32 {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "item_id must be 1-32 characters")
		return
	}
	if !isLowerHex(*req.MAC, 64) {
		writeError(w, http.StatusBadRequest, errInvalidRequest, "mac must be 64 lowercase hex characters")
		return
	}
	start, end := *req.Start, *req.End
	// end-start cannot overflow because start >= 0 is checked first.
	if start < 0 || end < start || end-start >= s.cfg.MaxRangeBytes {
		writeError(w, http.StatusBadRequest, errInvalidRange, "require 0 <= start <= end and end-start+1 <= max range")
		return
	}

	now := s.now().Unix()
	s.touch(r.Context(), sh.ID, now)
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(s.cfg.ChallengeTimeout + 30*time.Second))

	res, err := s.hub.Challenge(r.Context(), hub.Challenge{
		ShareID: sh.ID, ItemID: *req.ItemID, Start: start, End: end, TS: *req.TS, MAC: *req.MAC,
	}, s.cfg.ChallengeTimeout)
	switch {
	case errors.Is(err, hub.ErrOffline):
		writeError(w, http.StatusServiceUnavailable, errShareOffline, "")
	case errors.Is(err, hub.ErrProviderBusy):
		writeError(w, http.StatusTooManyRequests, errProviderBusy, "provider busy, retry later")
	case errors.Is(err, hub.ErrTimeout):
		writeError(w, http.StatusGatewayTimeout, errChallengeTimeout, "")
	case errors.Is(err, hub.ErrProviderGone):
		writeError(w, http.StatusGatewayTimeout, errChallengeTimeout, "provider disconnected")
	case err != nil:
		// Client went away (context cancelled): nothing useful to send.
		s.log.Debug("challenge aborted", "share_id", sh.ID, "err", err)
	default:
		status, body := challengeResultHTTP(res)
		writeJSON(w, status, body)
	}
}

// challengeResultHTTP maps a provider challenge_result to the §4.5 response.
func challengeResultHTTP(res hub.Result) (int, any) {
	if res.Malformed {
		return http.StatusBadGateway, errorBody{Error: errProviderError, Message: "malformed provider response"}
	}
	if res.OK {
		return http.StatusOK, map[string]string{"sha1": res.SHA1}
	}
	msg := truncateRunes(res.Message, 200)
	switch res.Code {
	case "busy":
		return http.StatusTooManyRequests, errorBody{Error: errProviderBusy, Message: msg}
	case "limit_exceeded":
		return http.StatusForbidden, errorBody{Error: errLimitExceeded, Message: msg}
	case "rejected":
		return http.StatusForbidden, errorBody{Error: errChallengeReject, Message: msg}
	case "not_found":
		return http.StatusNotFound, errorBody{Error: errItemNotFound, Message: msg}
	case "bad_request":
		return http.StatusBadRequest, errorBody{Error: errInvalidRange, Message: msg}
	default: // "error" and unknown codes
		return http.StatusBadGateway, errorBody{Error: errProviderError, Message: msg}
	}
}

// ---- helpers ----

// lookup loads a live share by the {id} path value, writing 404 on failure.
func (s *Server) lookup(w http.ResponseWriter, r *http.Request, withManifest bool) (*store.Share, bool) {
	id := r.PathValue("id")
	if !validShareID(id) {
		writeError(w, http.StatusNotFound, errShareNotFound, "")
		return nil, false
	}
	sh, err := s.store.Get(r.Context(), id, s.now().Unix(), withManifest)
	if s.storeErr(w, err, id) {
		return nil, false
	}
	return sh, true
}

func (s *Server) storeErr(w http.ResponseWriter, err error, id string) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, errShareNotFound, "")
	default:
		s.log.Error("store error", "share_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, errInternal, "")
	}
	return true
}

// authorize enforces the (share_id, IP) lockout and checks X-Auth-Token.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request, sh *store.Share) bool {
	ip := ipFrom(r)
	key := sh.ID + "|" + ip
	if blocked, retry := s.authFails.Blocked(key); blocked {
		writeRetry(w, retry, errTooManyAttempts, "too many failed attempts for this share")
		return false
	}
	tok := r.Header.Get("X-Auth-Token")
	if subtle.ConstantTimeCompare([]byte(tok), []byte(sh.AuthToken)) == 1 {
		return true
	}
	s.authFails.Add(key)
	if blocked, _ := s.authFails.Blocked(key); blocked {
		s.log.Warn("auth lockout engaged", "share_id", sh.ID, "ip", ip)
	} else {
		s.log.Info("invalid auth token", "share_id", sh.ID, "ip", ip)
	}
	writeError(w, http.StatusForbidden, errInvalidAuthToken, "")
	return false
}

func (s *Server) touch(ctx context.Context, id string, now int64) {
	if err := s.store.Touch(ctx, id, now); err != nil && ctx.Err() == nil {
		s.log.Error("refresh last_active_at failed", "share_id", id, "err", err)
	}
}

// decodeJSON decodes exactly one JSON value from r into v.
func decodeJSON(r io.Reader, v any) error {
	dec := json.NewDecoder(r)
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return err
		}
		return errors.New("unexpected data after JSON value")
	}
	return nil
}

func badBody(w http.ResponseWriter, err error) {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		writeError(w, http.StatusRequestEntityTooLarge, errTooLarge, "request body too large")
		return
	}
	writeError(w, http.StatusBadRequest, errInvalidRequest, "malformed JSON body")
}

func validShareID(id string) bool {
	if len(id) != 12 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// isStdBase64 checks the alphabet and padding shape of standard base64
// (Go's decoder would otherwise silently skip CR/LF).
func isStdBase64(s string) bool {
	if len(s) == 0 || len(s)%4 != 0 {
		return false
	}
	pad := paddingLen(s)
	for i := 0; i < len(s)-pad; i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/') {
			return false
		}
	}
	return true
}

func paddingLen(s string) int {
	n := 0
	for n < 2 && n < len(s) && s[len(s)-1-n] == '=' {
		n++
	}
	return n
}

const shareIDAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// newShareID returns 12 uniformly random [A-Za-z0-9] characters.
func newShareID() string {
	out := make([]byte, 0, 12)
	var buf [24]byte
	for len(out) < 12 {
		_, _ = rand.Read(buf[:])
		for _, b := range buf {
			if b >= 248 { // 248 = 4*62: reject to keep the distribution uniform
				continue
			}
			out = append(out, shareIDAlphabet[b%62])
			if len(out) == 12 {
				break
			}
		}
	}
	return string(out)
}

func randomB64URL(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n])
}
