package store

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSessions(t *testing.T) {
	s, dir := openStore(t)
	tok, err := s.CreateSession(ctx, "ana@example.com", t0.Add(12*time.Hour), t0)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.Session(ctx, tok, t0.Add(12*time.Hour-time.Second)); err != nil || got != "ana@example.com" {
		t.Fatalf("Session = %q, %v", got, err)
	}
	_, err = s.Session(ctx, tok, t0.Add(12*time.Hour))
	wantErr(t, err, ErrNotFound)
	_, err = s.Session(ctx, tok+"x", t0)
	wantErr(t, err, ErrNotFound)

	// Only the token's hash is stored.
	db, _ := os.ReadFile(filepath.Join(dir, "repass.db"))
	wal, _ := os.ReadFile(filepath.Join(dir, "repass.db-wal"))
	if bytes.Contains(append(db, wal...), []byte(tok)) {
		t.Fatal("raw session token on disk")
	}

	if err := s.DeleteSession(ctx, tok); err != nil {
		t.Fatal(err)
	}
	_, err = s.Session(ctx, tok, t0)
	wantErr(t, err, ErrNotFound)
}

func TestSweepDeletesExpiredSessions(t *testing.T) {
	s, _ := openStore(t)
	s.CreateSession(ctx, "a@example.com", t0.Add(time.Hour), t0)
	live, _ := s.CreateSession(ctx, "b@example.com", t0.Add(3*time.Hour), t0)
	if _, err := s.Sweep(ctx, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	var n int
	s.db.QueryRow(`SELECT count(*) FROM sessions`).Scan(&n)
	if n != 1 {
		t.Fatalf("sessions left = %d, want 1", n)
	}
	if _, err := s.Session(ctx, live, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
}
