package config

import (
	"bytes"
	"encoding/hex"
	"fmt"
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

		RateGroupCreatePerHr: 5, RateGroupPostPerHr: 60, RateGroupChallengePerHr: 600, MaxPostsPerGroup: 500,
		MaxGroupStorageBytes: 100 << 20, MaxGroupsPerConn: 50, MaxGroupPostsPerConn: 2000,
		MaxPendingPerGroup: 50, GroupTombstoneTTL: 7 * 24 * time.Hour,
	}
	if c != want {
		t.Fatalf("defaults = %+v", c)
	}
	if c.CreateBodyLimit() != 3<<20 {
		t.Fatalf("create body limit = %d", c.CreateBodyLimit())
	}
	if c.GroupCreateMode() != GroupCreateDisabled {
		t.Fatalf("group creation must be disabled by default, got %v", c.GroupCreateMode())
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

const testHMACHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

func TestGroupOverrides(t *testing.T) {
	c, err := Load(env(map[string]string{
		"GROUP_CREATE_TOKEN": "  s3cr3t-create  ", "ALLOW_OPEN_GROUP_CREATE": "true",
		"GROUP_TOKEN_SECRET": testHMACHex, "RATE_GROUP_CREATE_PER_HOUR": "2",
		"RATE_GROUP_POST_PER_HOUR": "10", "RATE_GROUP_CHALLENGE_PER_HOUR": "100",
		"MAX_POSTS_PER_GROUP": "20", "MAX_GROUP_STORAGE_MB": "3", "MAX_GROUPS_PER_CONN": "4",
		"MAX_GROUP_POSTS_PER_CONN": "30", "MAX_PENDING_PER_GROUP": "6", "GROUP_TOMBSTONE_DAYS": "2",
	}))
	if err != nil {
		t.Fatal(err)
	}
	key, _ := hex.DecodeString(testHMACHex)
	if string(c.GroupCreateToken) != "s3cr3t-create" || !c.AllowOpenGroupCreate ||
		!bytes.Equal([]byte(string(c.GroupTokenSecret)), key) || c.RateGroupCreatePerHr != 2 ||
		c.RateGroupPostPerHr != 10 || c.RateGroupChallengePerHr != 100 || c.MaxPostsPerGroup != 20 ||
		c.MaxGroupStorageBytes != 3<<20 || c.MaxGroupsPerConn != 4 || c.MaxGroupPostsPerConn != 30 ||
		c.MaxPendingPerGroup != 6 || c.GroupTombstoneTTL != 48*time.Hour {
		t.Fatalf("group overrides = %+v", c)
	}
}

func TestGroupCreateMode(t *testing.T) {
	for _, tc := range []struct {
		env  map[string]string
		want GroupCreateMode
	}{
		{nil, GroupCreateDisabled},
		{map[string]string{"ALLOW_OPEN_GROUP_CREATE": "false"}, GroupCreateDisabled},
		{map[string]string{"ALLOW_OPEN_GROUP_CREATE": "1"}, GroupCreateOpen},
		{map[string]string{"GROUP_CREATE_TOKEN": "x"}, GroupCreateToken},
		// A configured token always wins over open creation.
		{map[string]string{"GROUP_CREATE_TOKEN": "x", "ALLOW_OPEN_GROUP_CREATE": "true"}, GroupCreateToken},
		{map[string]string{"GROUP_CREATE_TOKEN": "   "}, GroupCreateDisabled},
	} {
		c, err := Load(env(tc.env))
		if err != nil {
			t.Fatal(err)
		}
		if got := c.GroupCreateMode(); got != tc.want {
			t.Errorf("%v: mode = %v, want %v", tc.env, got, tc.want)
		}
	}
}

func TestSecretsNeverPrinted(t *testing.T) {
	const token = "very-secret-create-token"
	c, err := Load(env(map[string]string{"GROUP_CREATE_TOKEN": token, "GROUP_TOKEN_SECRET": testHMACHex}))
	if err != nil {
		t.Fatal(err)
	}
	key := string(c.GroupTokenSecret)
	var logs bytes.Buffer
	slog.New(slog.NewTextHandler(&logs, nil)).Info("cfg", "config", c, "token", c.GroupCreateToken,
		"key", c.GroupTokenSecret)
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("cfg", "config", c, "token", c.GroupCreateToken,
		"key", c.GroupTokenSecret)
	for _, out := range []string{
		fmt.Sprintf("%v", c), fmt.Sprintf("%+v", c), fmt.Sprintf("%#v", c), fmt.Sprint(c.GroupCreateToken),
		fmt.Sprintf("%s %q", c.GroupTokenSecret, c.GroupCreateToken), logs.String(),
	} {
		if strings.Contains(out, token) || strings.Contains(out, key) || strings.Contains(out, testHMACHex) {
			t.Fatalf("secret leaked: %s", out)
		}
		if !strings.Contains(out, "[redacted]") {
			t.Fatalf("expected redaction marker in %s", out)
		}
	}
}

func TestInvalidValues(t *testing.T) {
	for k, v := range map[string]string{
		"MAX_RANGE_BYTES": "0", "CHALLENGE_TIMEOUT_SEC": "-1", "RATE_API_PER_SEC": "abc",
		"MAX_WS_PER_IP": "1.5", "LOG_LEVEL": "loud", "DB_PATH": "a?b", "RATE_API_BURST": "0",

		"ALLOW_OPEN_GROUP_CREATE": "maybe", "GROUP_TOKEN_SECRET": "zz" + testHMACHex[2:],
		"MAX_GROUP_STORAGE_MB": "0", "MAX_POSTS_PER_GROUP": "-5", "MAX_PENDING_PER_GROUP": "x",
		"GROUP_TOMBSTONE_DAYS": "0", "RATE_GROUP_CHALLENGE_PER_HOUR": "1e3",
		"GROUP_CREATE_TOKEN": strings.Repeat("t", 257),
	} {
		if _, err := Load(env(map[string]string{k: v})); err == nil || !strings.Contains(err.Error(), k) {
			t.Errorf("%s=%q: err = %v", k, v, err)
		}
	}
}

func TestGroupTokenSecretTooShort(t *testing.T) {
	short := testHMACHex[:62] // 31 bytes
	_, err := Load(env(map[string]string{"GROUP_TOKEN_SECRET": short}))
	if err == nil || !strings.Contains(err.Error(), "GROUP_TOKEN_SECRET") {
		t.Fatalf("err = %v", err)
	}
	// The rejected value itself must never be echoed back.
	if strings.Contains(err.Error(), short) {
		t.Fatalf("error message leaks the secret: %v", err)
	}
	_, err = Load(env(map[string]string{"GROUP_CREATE_TOKEN": strings.Repeat("q", 300)}))
	if err == nil || strings.Contains(err.Error(), strings.Repeat("q", 300)) {
		t.Fatalf("err = %v", err)
	}
}
