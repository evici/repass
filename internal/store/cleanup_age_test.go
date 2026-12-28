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

// However late a sweep finds them, files count from when they should have
// gone: at the secret's expiry, or for an unfinished upload at the end of its
// window if that is earlier. The reported expiry stays the secret's own.
func TestCleanupAgeOfLateSweep(t *testing.T) {
	for _, tc := range []struct {
		name     string
		complete bool
		lifetime time.Duration
		eligible time.Duration // after t0
	}{
		{"stalled upload", false, 24 * time.Hour, UploadWindow},
		{"stalled upload past its expiry", false, 2 * time.Hour, UploadWindow},
		{"pending upload that expired first", false, 30 * time.Minute, 30 * time.Minute},
		{"complete file", true, 2 * time.Hour, 2 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, dir := openStore(t)
			expires := t0.Add(tc.lifetime)
			c := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 1, ExpiresAt: expires})
			if tc.complete {
				upload(t, s, c, "x")
			}
			unblock := block(t, dir, c.ID)
			now := t0.Add(5 * time.Hour)
			got, err := s.Sweep(ctx, now)
			if err == nil {
				t.Fatal("sweep deleted blocked files")
			}
			if len(got) != 1 || got[0].ID != c.ID || !got[0].ExpiresAt.Equal(expires) {
				t.Fatalf("expired %+v, want the secret with its own expiry", got)
			}
			wantAge(t, s, now, now.Sub(t0.Add(tc.eligible)))
			unblock()
			now = now.Add(time.Minute)
			mustSweep(t, s, now)
			wantAge(t, s, now, 0)
		})
	}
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

// Replacing or burning a stalled answer before any sweep has seen it counts
// from the end of its upload window; an answer still in its window, from now.
func TestCleanupAgeOfUnsweptAnswer(t *testing.T) {
	replace := func(s *SQLite, r CreatedRequest, now time.Time) error {
		ns := NewSecret{Meta: pwMeta, Verifier: ver, KeyVerifier: kver, EphPub: []byte("eph"), HasFile: true, FileSize: 1}
		_, err := s.Respond(ctx, r.ID, []byte("proof"), ns, at(now))
		return err
	}
	burn := func(s *SQLite, r CreatedRequest, now time.Time) error {
		_, _, err := s.BurnRequest(ctx, r.ID, r.ManageToken, now)
		return err
	}
	for name, end := range map[string]func(*SQLite, CreatedRequest, time.Time) error{"replace": replace, "burn": burn} {
		for _, tc := range []struct{ after, eligible time.Duration }{
			{30 * time.Minute, 30 * time.Minute},
			{3 * time.Hour, UploadWindow},
		} {
			t.Run(name+" after "+tc.after.String(), func(t *testing.T) {
				s, dir := openStore(t)
				r := newReq(t, s, t0.Add(48*time.Hour))
				respondFile(t, s, r.ID, t0)
				unblock := block(t, dir, r.ID)
				now := t0.Add(tc.after)
				if err := end(s, r, now); err == nil {
					t.Fatal("deleted blocked files")
				}
				now = now.Add(5 * time.Minute)
				wantAge(t, s, now, now.Sub(t0.Add(tc.eligible)))
				unblock()
				mustSweep(t, s, now)
				wantAge(t, s, now, 0)
			})
		}
	}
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
