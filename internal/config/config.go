// Package config loads Relay settings from environment variables.
package config

import (
	"encoding/hex"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Secret is a string setting that must never appear in logs. fmt verbs
// (%v, %+v, %s) and slog print "[redacted]"; use string(s) to read it.
type Secret string

func (Secret) String() string                 { return redacted("") }
func (Secret) GoString() string               { return redacted("") }
func (Secret) LogValue() slog.Value           { return slog.StringValue(redacted("")) }
func (s Secret) MarshalText() ([]byte, error) { return []byte(redacted(string(s))), nil }

func redacted(string) string { return "[redacted]" }

// Config holds all runtime settings. Defaults follow PROTOCOL.md and
// GROUPS_PROTOCOL.md §11.
type Config struct {
	ListenAddr       string        // LISTEN_ADDR
	DBPath           string        // DB_PATH
	MaxManifestBytes int           // MAX_MANIFEST_BYTES: decoded encrypted_manifest payload limit
	MaxRangeBytes    int64         // MAX_RANGE_BYTES: max challenge range length (end-start+1)
	ChallengeTimeout time.Duration // CHALLENGE_TIMEOUT_SEC
	DeadShareTTL     time.Duration // DEAD_SHARE_TTL_DAYS
	RateCreatePerHr  int           // RATE_CREATE_PER_HOUR: POST /v1/shares per IP per hour
	RateAPIPerSec    float64       // RATE_API_PER_SEC: token refill rate for other /v1/* requests per IP
	RateAPIBurst     int           // RATE_API_BURST: token bucket size
	MaxWSPerIP       int           // MAX_WS_PER_IP: concurrent WebSocket connections per IP
	AuthFailPerHour  int           // AUTH_FAIL_PER_HOUR: invalid_auth_token per (share_id, IP) before lockout
	TrustProxyHeader string        // TRUST_PROXY_HEADER: e.g. X-Real-IP, CF-Connecting-IP
	LogLevel         slog.Level    // LOG_LEVEL: debug|info|warn|error

	// Groups (GROUPS_PROTOCOL.md §11).
	GroupCreateToken        Secret        // GROUP_CREATE_TOKEN: required X-Group-Create-Token when non-empty
	AllowOpenGroupCreate    bool          // ALLOW_OPEN_GROUP_CREATE: anyone may create groups when no token is set
	GroupTokenSecret        Secret        // GROUP_TOKEN_SECRET (hex, >= 32 bytes; holds the decoded bytes); "" = generated and kept in relay_meta
	RateGroupCreatePerHr    int           // RATE_GROUP_CREATE_PER_HOUR: POST /v1/groups per IP per hour
	RateGroupPostPerHr      int           // RATE_GROUP_POST_PER_HOUR: posts per member per hour
	RateGroupChallengePerHr int           // RATE_GROUP_CHALLENGE_PER_HOUR: challenges per (group, member) per hour
	MaxPostsPerGroup        int           // MAX_POSTS_PER_GROUP: hard cap; owners may lower it per group
	MaxGroupStorageBytes    int64         // MAX_GROUP_STORAGE_MB: total encrypted manifest bytes per group
	MaxGroupsPerConn        int           // MAX_GROUPS_PER_CONN: groups one WebSocket may authenticate
	MaxGroupPostsPerConn    int           // MAX_GROUP_POSTS_PER_CONN: posts one WebSocket may seed
	MaxPendingPerGroup      int           // MAX_PENDING_PER_GROUP: members awaiting approval
	GroupTombstoneTTL       time.Duration // GROUP_TOMBSTONE_DAYS: dissolved group / deleted post tombstones
}

// GroupCreateMode describes how POST /v1/groups is gated.
type GroupCreateMode int

const (
	GroupCreateDisabled GroupCreateMode = iota // no token, open creation off → 403 group_create_disabled
	GroupCreateToken                           // X-Group-Create-Token must match
	GroupCreateOpen                            // anyone (still rate limited per IP)
)

// GroupCreateMode reports the effective group creation policy.
func (c Config) GroupCreateMode() GroupCreateMode {
	switch {
	case c.GroupCreateToken != "":
		return GroupCreateToken
	case c.AllowOpenGroupCreate:
		return GroupCreateOpen
	default:
		return GroupCreateDisabled
	}
}

// Default returns the configuration with every value at its protocol default.
func Default() Config {
	return Config{
		ListenAddr:       ":8080",
		DBPath:           "./data/relay.db",
		MaxManifestBytes: 2 << 20,
		MaxRangeBytes:    1 << 20,
		ChallengeTimeout: 28 * time.Second,
		DeadShareTTL:     30 * 24 * time.Hour,
		RateCreatePerHr:  30,
		RateAPIPerSec:    15,
		RateAPIBurst:     30,
		MaxWSPerIP:       5,
		AuthFailPerHour:  10,
		LogLevel:         slog.LevelInfo,

		RateGroupCreatePerHr:    5,
		RateGroupPostPerHr:      60,
		RateGroupChallengePerHr: 600,
		MaxPostsPerGroup:        500,
		MaxGroupStorageBytes:    100 << 20,
		MaxGroupsPerConn:        50,
		MaxGroupPostsPerConn:    2000,
		MaxPendingPerGroup:      50,
		GroupTombstoneTTL:       7 * 24 * time.Hour,
	}
}

// Load reads the configuration through getenv (normally os.Getenv).
func Load(getenv func(string) string) (Config, error) {
	c := Default()
	var errs []string
	str := func(key string, dst *string) {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			*dst = v
		}
	}
	posInt := func(key string, dst *int, max int) {
		v := strings.TrimSpace(getenv(key))
		if v == "" {
			return
		}
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 || n > max {
			errs = append(errs, fmt.Sprintf("%s must be an integer in 1..%d, got %q", key, max, v))
			return
		}
		*dst = n
	}
	boolean := func(key string, dst *bool) {
		v := strings.TrimSpace(getenv(key))
		if v == "" {
			return
		}
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s must be true or false, got %q", key, v))
			return
		}
		*dst = b
	}

	str("LISTEN_ADDR", &c.ListenAddr)
	str("DB_PATH", &c.DBPath)
	posInt("MAX_MANIFEST_BYTES", &c.MaxManifestBytes, 64<<20)

	rangeBytes := int(c.MaxRangeBytes)
	posInt("MAX_RANGE_BYTES", &rangeBytes, math.MaxInt32)
	c.MaxRangeBytes = int64(rangeBytes)

	timeoutSec := int(c.ChallengeTimeout / time.Second)
	posInt("CHALLENGE_TIMEOUT_SEC", &timeoutSec, 600)
	c.ChallengeTimeout = time.Duration(timeoutSec) * time.Second

	deadDays := int(c.DeadShareTTL / (24 * time.Hour))
	posInt("DEAD_SHARE_TTL_DAYS", &deadDays, 3650)
	c.DeadShareTTL = time.Duration(deadDays) * 24 * time.Hour

	posInt("RATE_CREATE_PER_HOUR", &c.RateCreatePerHr, 1_000_000)
	if v := strings.TrimSpace(getenv("RATE_API_PER_SEC")); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || !(f > 0) || f > 1_000_000 {
			errs = append(errs, fmt.Sprintf("RATE_API_PER_SEC must be a positive number, got %q", v))
		} else {
			c.RateAPIPerSec = f
		}
	}
	posInt("RATE_API_BURST", &c.RateAPIBurst, 1_000_000)
	posInt("MAX_WS_PER_IP", &c.MaxWSPerIP, 1_000_000)
	posInt("AUTH_FAIL_PER_HOUR", &c.AuthFailPerHour, 1_000_000)

	if v := strings.TrimSpace(getenv("TRUST_PROXY_HEADER")); v != "" {
		c.TrustProxyHeader = http.CanonicalHeaderKey(v)
	}
	if v := strings.TrimSpace(getenv("LOG_LEVEL")); v != "" {
		if err := c.LogLevel.UnmarshalText([]byte(v)); err != nil {
			errs = append(errs, fmt.Sprintf("LOG_LEVEL must be debug|info|warn|error, got %q", v))
		}
	}
	if strings.ContainsRune(c.DBPath, '?') {
		errs = append(errs, "DB_PATH must not contain '?'")
	}

	// ---- groups ----
	// Secret values are never echoed back in error messages.
	if v := strings.TrimSpace(getenv("GROUP_CREATE_TOKEN")); v != "" {
		if len(v) > 256 {
			errs = append(errs, "GROUP_CREATE_TOKEN must be at most 256 bytes")
		} else {
			c.GroupCreateToken = Secret(v)
		}
	}
	boolean("ALLOW_OPEN_GROUP_CREATE", &c.AllowOpenGroupCreate)
	if v := strings.TrimSpace(getenv("GROUP_TOKEN_SECRET")); v != "" {
		b, err := hex.DecodeString(v)
		if err != nil || len(b) < 32 {
			errs = append(errs, "GROUP_TOKEN_SECRET must be hex encoding at least 32 bytes")
		} else {
			c.GroupTokenSecret = Secret(b)
		}
	}
	posInt("RATE_GROUP_CREATE_PER_HOUR", &c.RateGroupCreatePerHr, 1_000_000)
	posInt("RATE_GROUP_POST_PER_HOUR", &c.RateGroupPostPerHr, 1_000_000)
	posInt("RATE_GROUP_CHALLENGE_PER_HOUR", &c.RateGroupChallengePerHr, 1_000_000)
	posInt("MAX_POSTS_PER_GROUP", &c.MaxPostsPerGroup, 100_000)

	storageMB := int(c.MaxGroupStorageBytes >> 20)
	posInt("MAX_GROUP_STORAGE_MB", &storageMB, 1<<20)
	c.MaxGroupStorageBytes = int64(storageMB) << 20

	posInt("MAX_GROUPS_PER_CONN", &c.MaxGroupsPerConn, 10_000)
	posInt("MAX_GROUP_POSTS_PER_CONN", &c.MaxGroupPostsPerConn, 1_000_000)
	posInt("MAX_PENDING_PER_GROUP", &c.MaxPendingPerGroup, 100_000)

	tombDays := int(c.GroupTombstoneTTL / (24 * time.Hour))
	posInt("GROUP_TOMBSTONE_DAYS", &tombDays, 3650)
	c.GroupTombstoneTTL = time.Duration(tombDays) * 24 * time.Hour

	if len(errs) > 0 {
		return c, fmt.Errorf("invalid configuration: %s", strings.Join(errs, "; "))
	}
	return c, nil
}

// CreateBodyLimit is the request body limit for POST /v1/shares and for
// group post create/update: 3 MiB by default, raised automatically when
// MAX_MANIFEST_BYTES needs more room. Group posts carry a card (<= 32 KiB
// decoded) next to the manifest, which the 64 KiB JSON margin covers.
func (c Config) CreateBodyLimit() int64 {
	const base = 3 << 20
	need := int64(4*((c.MaxManifestBytes+2)/3)) + 64<<10 // base64 text + JSON overhead
	return max(base, need)
}
