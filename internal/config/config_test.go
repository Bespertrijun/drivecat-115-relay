package config

import (
	"log/slog"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestDefaults(t *testing.T) {
	c, err := Load(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		ListenAddr: ":8080", DBPath: "./data/relay.db", MaxManifestBytes: 2097152, MaxRangeBytes: 1048576,
		ChallengeTimeout: 28 * time.Second, DeadShareTTL: 30 * 24 * time.Hour, RateCreatePerHr: 30,
		RateAPIPerSec: 15, RateAPIBurst: 30, MaxWSPerIP: 5, AuthFailPerHour: 10, LogLevel: slog.LevelInfo,
	}
	if c != want {
		t.Fatalf("defaults = %+v", c)
	}
	if c.CreateBodyLimit() != 3<<20 {
		t.Fatalf("create body limit = %d", c.CreateBodyLimit())
	}
}

func TestOverrides(t *testing.T) {
	c, err := Load(env(map[string]string{
		"LISTEN_ADDR": "127.0.0.1:9000", "DB_PATH": "/data/x.db", "MAX_MANIFEST_BYTES": "4194304",
		"MAX_RANGE_BYTES": "65536", "CHALLENGE_TIMEOUT_SEC": "10", "DEAD_SHARE_TTL_DAYS": "7",
		"RATE_CREATE_PER_HOUR": "5", "RATE_API_PER_SEC": "2.5", "RATE_API_BURST": "8", "MAX_WS_PER_IP": "3",
		"AUTH_FAIL_PER_HOUR": "4", "TRUST_PROXY_HEADER": "cf-connecting-ip", "LOG_LEVEL": "debug",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.ListenAddr != "127.0.0.1:9000" || c.DBPath != "/data/x.db" || c.MaxManifestBytes != 4<<20 ||
		c.MaxRangeBytes != 65536 || c.ChallengeTimeout != 10*time.Second || c.DeadShareTTL != 7*24*time.Hour ||
		c.RateCreatePerHr != 5 || c.RateAPIPerSec != 2.5 || c.RateAPIBurst != 8 || c.MaxWSPerIP != 3 ||
		c.AuthFailPerHour != 4 || c.TrustProxyHeader != "Cf-Connecting-Ip" || c.LogLevel != slog.LevelDebug {
		t.Fatalf("overrides = %+v", c)
	}
	if c.CreateBodyLimit() <= 4*(4<<20)/3 {
		t.Fatalf("create body limit must grow with MAX_MANIFEST_BYTES: %d", c.CreateBodyLimit())
	}
}

func TestInvalidValues(t *testing.T) {
	for k, v := range map[string]string{
		"MAX_RANGE_BYTES": "0", "CHALLENGE_TIMEOUT_SEC": "-1", "RATE_API_PER_SEC": "abc",
		"MAX_WS_PER_IP": "1.5", "LOG_LEVEL": "loud", "DB_PATH": "a?b", "RATE_API_BURST": "0",
	} {
		if _, err := Load(env(map[string]string{k: v})); err == nil || !strings.Contains(err.Error(), k) {
			t.Errorf("%s=%q: err = %v", k, v, err)
		}
	}
}
