package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"repass/internal/events"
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

func (s *countingSweeper) CleanUp(context.Context, time.Time) (bool, error) { return false, nil }

// backlogSweeper expires one secret in its first Sweep and leaves a backlog
// that takes that many CleanUp calls. onCleanUp, if set, runs in each call.
type backlogSweeper struct {
	backlog   int
	onCleanUp func(call int) error
	sweeps    int
	cleanUps  []time.Time
}

func (s *backlogSweeper) Sweep(context.Context, time.Time) ([]store.Expired, error) {
	if s.sweeps++; s.sweeps > 1 {
		return nil, nil
	}
	return []store.Expired{{ID: "a"}}, errors.New("a stuck file")
}

func (s *backlogSweeper) CleanUp(_ context.Context, now time.Time) (bool, error) {
	s.cleanUps = append(s.cleanUps, now)
	if s.onCleanUp != nil {
		if err := s.onCleanUp(len(s.cleanUps)); err != nil {
			return false, err
		}
	}
	s.backlog = max(s.backlog-1, 0)
	return s.backlog > 0, nil
}

// A backlog is worked off after a single tick, with that tick's time, without
// sweeping or emitting again.
func TestSweeperContinuesBacklogBetweenTicks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		s := &backlogSweeper{backlog: 5}
		ticks := make(chan time.Time)
		emitted := 0
		go sweepOn(ctx, s, ticks, func(events.Event) { emitted++ })
		now := time.Unix(1_800_000_000, 0)
		ticks <- now
		synctest.Wait() // idle again: no spinning
		if s.sweeps != 1 || emitted != 1 || len(s.cleanUps) != 5 {
			t.Fatalf("%d sweeps, %d events, %d cleanups; want 1, 1, 5", s.sweeps, emitted, len(s.cleanUps))
		}
		for _, at := range s.cleanUps {
			if !at.Equal(now) {
				t.Fatalf("cleanup at %v, want the tick's %v", at, now)
			}
		}
		ticks <- now.Add(time.Minute)
		synctest.Wait()
		if s.sweeps != 2 || emitted != 1 || len(s.cleanUps) != 6 {
			t.Fatalf("%d sweeps, %d events, %d cleanups; want 2, 1, 6", s.sweeps, emitted, len(s.cleanUps))
		}
	})
}

// A failing store is not retried before the next tick.
func TestSweeperStopsBacklogOnError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		s := &backlogSweeper{backlog: 5, onCleanUp: func(call int) error {
			if call == 2 {
				return errors.New("database failed")
			}
			return nil
		}}
		ticks := make(chan time.Time)
		go sweepOn(ctx, s, ticks, func(events.Event) {})
		ticks <- time.Unix(1_800_000_000, 0)
		synctest.Wait()
		if len(s.cleanUps) != 2 {
			t.Fatalf("%d cleanups, want 2", len(s.cleanUps))
		}
	})
}

// A tick during a backlog gets its sweep before the next cleanup, and
// cancelling leaves the rest of the backlog.
func TestSweeperBacklogYields(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		ticks := make(chan time.Time, 1)
		s := &backlogSweeper{backlog: 5}
		s.onCleanUp = func(call int) error {
			switch call {
			case 1:
				ticks <- time.Unix(1_800_000_060, 0)
			case 2:
				cancel()
			}
			return nil
		}
		done := make(chan struct{})
		go func() { sweepOn(ctx, s, ticks, func(events.Event) {}); close(done) }()
		ticks <- time.Unix(1_800_000_000, 0)
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("sweeper did not stop")
		}
		if s.sweeps != 2 || len(s.cleanUps) != 2 {
			t.Fatalf("%d sweeps, %d cleanups; want 2, 2", s.sweeps, len(s.cleanUps))
		}
	})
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
