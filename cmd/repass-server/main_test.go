package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"repass/internal/store"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestEnvOverridesDefault(t *testing.T) {
	cfg, err := parseConfig(nil, env(map[string]string{"REPASS_PORT": "9000"}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.port != 9000 {
		t.Fatalf("port = %d, want 9000", cfg.port)
	}
}

func TestFlagOverridesEnv(t *testing.T) {
	cfg, err := parseConfig([]string{"--port", "7000"}, env(map[string]string{"REPASS_PORT": "9000"}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.port != 7000 {
		t.Fatalf("port = %d, want 7000", cfg.port)
	}
}

func TestDashedFlagMapsToUnderscoreEnv(t *testing.T) {
	cfg, err := parseConfig(nil, env(map[string]string{"REPASS_PUBLIC_URL": "https://x.example"}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.auth.PublicURL != "https://x.example" {
		t.Fatalf("PublicURL = %q", cfg.auth.PublicURL)
	}
}

func TestInvalidEnvValueIsError(t *testing.T) {
	if _, err := parseConfig(nil, env(map[string]string{"REPASS_PORT": "abc"})); err == nil {
		t.Fatal("want error for REPASS_PORT=abc")
	}
}

func TestT4Defaults(t *testing.T) {
	cfg, err := parseConfig(nil, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.dataDir != "data" || cfg.api.MaxTextBytes != 65536 || !cfg.api.AllowCustomExpiry || cfg.api.MaxExpiry != 30*24*time.Hour {
		t.Fatalf("defaults = %+v", cfg)
	}
}

func TestMaxExpiryAcceptsDaysAndDurations(t *testing.T) {
	for in, want := range map[string]time.Duration{"7d": 7 * 24 * time.Hour, "36h": 36 * time.Hour, "90m": 90 * time.Minute} {
		cfg, err := parseConfig(nil, env(map[string]string{"REPASS_MAX_EXPIRY": in}))
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if cfg.api.MaxExpiry != want {
			t.Fatalf("%s: MaxExpiry = %v, want %v", in, cfg.api.MaxExpiry, want)
		}
	}
	// 213504d overflows int64 nanoseconds and would wrap to about 25 minutes.
	for _, in := range []string{"x", "d", "-1d", "+7d", "0", "1.5d", "213504d", "300000d"} {
		if _, err := parseConfig([]string{"--max-expiry", in}, env(nil)); err == nil {
			t.Fatalf("%s: want error", in)
		}
	}
}

func TestBoolAndIntFlagsFromEnv(t *testing.T) {
	cfg, err := parseConfig(nil, env(map[string]string{
		"REPASS_ALLOW_CUSTOM_EXPIRY": "false",
		"REPASS_MAX_TEXT_BYTES":      "1000",
		"REPASS_DATA_DIR":            "/var/lib/repass",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.api.AllowCustomExpiry || cfg.api.MaxTextBytes != 1000 || cfg.dataDir != "/var/lib/repass" {
		t.Fatalf("cfg = %+v", cfg)
	}
}

func TestMaxTextBytesMustFitSmallestBucket(t *testing.T) {
	for _, v := range []string{"0", "-1", "255"} {
		if _, err := parseConfig([]string{"--max-text-bytes", v}, env(nil)); err == nil {
			t.Fatalf("max-text-bytes %s: want error", v)
		}
	}
	if _, err := parseConfig([]string{"--max-text-bytes", "256"}, env(nil)); err != nil {
		t.Fatal(err)
	}
}

type countingSweeper struct{ n atomic.Int32 }

func (s *countingSweeper) Sweep(context.Context, time.Time) ([]store.Expired, error) {
	s.n.Add(1)
	return nil, nil
}

func TestSweeperRunsUntilCancelled(t *testing.T) {
	s := &countingSweeper{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { sweepEvery(ctx, s, time.Millisecond, nil); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for s.n.Load() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("swept %d times in 5s", s.n.Load())
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("sweeper did not stop")
	}
}

func TestMaxFileBytes(t *testing.T) {
	cfg, err := parseConfig(nil, env(nil))
	if err != nil || cfg.api.MaxFileBytes != 100<<20 {
		t.Fatalf("default max-file-bytes = %d, %v", cfg.api.MaxFileBytes, err)
	}
	cfg, err = parseConfig(nil, env(map[string]string{"REPASS_MAX_FILE_BYTES": "5000000000"}))
	if err != nil || cfg.api.MaxFileBytes != 5_000_000_000 {
		t.Fatalf("env max-file-bytes = %d, %v", cfg.api.MaxFileBytes, err)
	}
	if _, err := parseConfig([]string{"--max-file-bytes", "-1"}, env(nil)); err == nil {
		t.Fatal("negative max-file-bytes: want error")
	}
}

func TestWebhookURLNeedsSecret(t *testing.T) {
	if _, err := parseConfig([]string{"--webhook-url", "https://hooks.example/x"}, env(nil)); err == nil {
		t.Fatal("webhook-url without webhook-secret: want error")
	}
	cfg, err := parseConfig(nil, env(map[string]string{
		"REPASS_WEBHOOK_URL": "https://hooks.example/x", "REPASS_WEBHOOK_SECRET": "s", "REPASS_AUDIT_LOG": "/var/log/repass.jsonl"}))
	if err != nil || cfg.webhookURL != "https://hooks.example/x" || cfg.webhookSecret != "s" || cfg.auditLog != "/var/log/repass.jsonl" {
		t.Fatalf("cfg = %+v, %v", cfg, err)
	}
}
