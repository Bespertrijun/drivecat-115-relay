// Package config loads Relay settings from environment variables.
package config

import (
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Config holds all runtime settings. Defaults follow PROTOCOL.md.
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
}

// Default returns the configuration with every value at its PROTOCOL.md default.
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

	if len(errs) > 0 {
		return c, fmt.Errorf("invalid configuration: %s", strings.Join(errs, "; "))
	}
	return c, nil
}

// CreateBodyLimit is the request body limit for POST /v1/shares: 3 MiB by
// default, raised automatically when MAX_MANIFEST_BYTES needs more room.
func (c Config) CreateBodyLimit() int64 {
	const base = 3 << 20
	need := int64(4*((c.MaxManifestBytes+2)/3)) + 64<<10 // base64 text + JSON overhead
	return max(base, need)
}
