package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

func wantAge(t *testing.T, s *SQLite, now time.Time, want time.Duration) {
	t.Helper()
	if got, err := s.OldestCleanup(ctx, now); err != nil || got != want {
		t.Fatalf("oldest cleanup = %v, %v; want %v", got, err, want)
	}
}

// The age counts from when the files should first have gone: failed tries
// postpone the next one but don't make the cleanup look younger.
func TestCleanupAgeSurvivesRetries(t *testing.T) {
	s, dir := openStore(t)
	wantAge(t, s, t0, 0)
	c := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 1})
	upload(t, s, c, "x")
	unblock := block(t, dir, c.ID)
	if _, _, err := s.Burn(ctx, c.ID, c.StatusToken, t0); err == nil {
		t.Fatal("burn deleted blocked files")
	}
	now := t0
	for range 3 {
		now = now.Add(time.Minute)
		if _, err := s.Sweep(ctx, now); err == nil {
			t.Fatal("sweep deleted blocked files")
		}
		wantAge(t, s, now, now.Sub(t0)) // though not due again yet
	}
	unblock()
	now = now.Add(time.Minute)
	mustSweep(t, s, now)
	wantAge(t, s, now, 0)
}

// A file that may still be downloaded is not overdue. A failed deletion after
// the download is, from the download on.
func TestCleanupAgeRespectsDownloadGrant(t *testing.T) {
	s, dir := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("m"), OneTime: true, HasFile: true, FileSize: 1})
	upload(t, s, c, "x")
	o, err := s.OpenSecret(ctx, c.ID, kver, ver, t0)
	if err != nil {
		t.Fatal(err)
	}
	wantAge(t, s, t0.Add(DownloadTTL-time.Millisecond), 0)
	block(t, dir, c.ID)
	if _, err := readFile(s, c.ID, o.DownloadToken, t0.Add(time.Minute)); err == nil {
		t.Fatal("download deleted blocked files")
	}
	wantAge(t, s, t0.Add(3*time.Minute), 2*time.Minute)
}

// Queueing a cleanup again keeps its first time; replacing the answer ends it.
func TestCleanupAgeOfReplacedAnswer(t *testing.T) {
	s, dir := openStore(t)
	r := newReq(t, s, t0.Add(48*time.Hour))
	respondFile(t, s, r.ID, t0)
	unblock := block(t, dir, r.ID)
	ns := NewSecret{Meta: pwMeta, Verifier: ver, KeyVerifier: kver, EphPub: []byte("eph"), HasFile: true, FileSize: 1}
	for i := range 2 {
		if _, err := s.Respond(ctx, r.ID, []byte("proof"), ns, at(t0.Add(time.Duration(i)*time.Minute))); err == nil {
			t.Fatal("respond over blocked files succeeded")
		}
	}
	now := t0.Add(5 * time.Minute)
	wantAge(t, s, now, 5*time.Minute)
	unblock()
	respondFile(t, s, r.ID, now)
	wantAge(t, s, now, 0)
}

func TestOldestCleanupIsBounded(t *testing.T) {
	s, _ := openStore(t)
	var id, parent, unused int
	var plan string
	if err := s.db.QueryRow("EXPLAIN QUERY PLAN "+oldestCleanup).Scan(&id, &parent, &unused, &plan); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan, "SEARCH") || !strings.Contains(plan, "file_cleanups_eligible_at") {
		t.Fatalf("plan = %s", plan)
	}
	// The one connection is busy: give up at the deadline.
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	short, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer cancel()
	if _, err := s.OldestCleanup(short, t0); err == nil {
		t.Fatal("read did not give up")
	}
}
