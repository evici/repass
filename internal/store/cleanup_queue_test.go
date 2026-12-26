package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Tests for the cleanup queue itself.

func queued(tb testing.TB, s *SQLite) int {
	tb.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM file_cleanups`).Scan(&n); err != nil {
		tb.Fatal(err)
	}
	return n
}

// A sweep that selected a stalled answer must not touch the one replacing it.
func TestStaleSweepSparesReplacement(t *testing.T) {
	s, dir := openStore(t)
	r := newReq(t, s, t0.Add(48*time.Hour))
	respondFile(t, s, r.ID, t0)
	now := t0.Add(UploadWindow)
	stale := []dueSecret{{Expired: Expired{ID: r.ID}, answer: true}}

	c := respondFile(t, s, r.ID, now)
	if err := s.AppendPart(ctx, r.ID, c.UploadToken, 0, strings.NewReader("n"), now); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		if ended, err := s.expireSecrets(ctx, stale, now); err != nil || len(ended) != 0 {
			t.Fatalf("expired the replacement: %+v, %v", ended, err)
		}
		// Even with a leftover queue row, files in use stay.
		if _, err := s.db.Exec(`INSERT OR REPLACE INTO file_cleanups VALUES (?, 0, 0)`, r.ID); err != nil {
			t.Fatal(err)
		}
		if errs, err := s.cleanUp(ctx, []string{r.ID}, now); err != nil || len(errs) != 0 {
			t.Fatal(errs, err)
		}
	}
	check()
	wantFiles(t, dir, r.ID+".part")
	if _, err := s.CompleteUpload(ctx, r.ID, c.UploadToken, at(now)); err != nil {
		t.Fatal(err)
	}
	check()
	wantFiles(t, dir, r.ID)
}

// Replacements racing sweeps that expire the old answer always end up usable.
func TestReplacementRacingSweep(t *testing.T) {
	s, dir := openStore(t)
	now := t0.Add(UploadWindow)
	for range 50 {
		r := newReq(t, s, t0.Add(48*time.Hour))
		old := respondFile(t, s, r.ID, t0)
		if err := s.AppendPart(ctx, r.ID, old.UploadToken, 0, strings.NewReader("o"), t0); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Go(func() {
			if got, err := s.Sweep(ctx, now); err != nil || len(got) != 0 {
				t.Errorf("sweep = %+v, %v", got, err)
			}
		})
		wg.Go(func() {
			ns := NewSecret{Meta: pwMeta, Verifier: ver, KeyVerifier: kver, EphPub: []byte("eph"), HasFile: true, FileSize: 1}
			a, err := s.Respond(ctx, r.ID, []byte("proof"), ns, at(now))
			if err == nil {
				err = s.AppendPart(ctx, r.ID, a.UploadToken, 0, strings.NewReader("n"), now)
			}
			if err == nil {
				_, err = s.CompleteUpload(ctx, r.ID, a.UploadToken, at(now))
			}
			if err != nil {
				t.Errorf("replace: %v", err)
			}
		})
		wg.Wait()
		mustSweep(t, s, now.Add(2*cleanupRetry))
		if b, err := os.ReadFile(filepath.Join(dir, "files", r.ID)); err != nil || string(b) != "n" {
			t.Fatalf("replacement file = %q, %v", b, err)
		}
	}
	if n := queued(t, s); n != 0 {
		t.Fatalf("%d cleanups left", n)
	}
}

// Stuck files are tried once per sweep and don't keep others from deletion.
func TestStuckCleanupsDoNotStarveOthers(t *testing.T) {
	s, dir := openStore(t)
	const stuck = cleanupBatch + 10
	for i := range stuck {
		id := fmt.Sprintf("stuck-%d", i)
		block(t, dir, id)
		if _, err := s.db.Exec(`INSERT INTO file_cleanups VALUES (?, 0, 0)`, id); err != nil {
			t.Fatal(err)
		}
	}
	c := create(t, s, NewSecret{Meta: []byte("m"), OneTime: true, HasFile: true, FileSize: 1})
	upload(t, s, c, "x")
	if _, err := s.OpenSecret(ctx, c.ID, kver, ver, t0); err != nil {
		t.Fatal(err)
	}
	now := t0.Add(DownloadTTL)
	_, err := s.Sweep(ctx, now)
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("and %d more file errors", stuck-maxFileErrors)) {
		t.Fatalf("sweep error = %v", err)
	}
	if strings.Contains(err.Error(), "stuck-") {
		t.Fatalf("error shows a raw id: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "files", c.ID)); !os.IsNotExist(err) {
		t.Fatalf("file behind stuck ones not deleted: %v", err)
	}
	mustSweep(t, s, now.Add(cleanupRetry-time.Millisecond)) // waits before retrying
	if _, err := s.Sweep(ctx, now.Add(cleanupRetry)); err == nil {
		t.Fatal("stuck files not retried")
	}
	if n := queued(t, s); n != stuck {
		t.Fatalf("%d cleanups queued, want %d", n, stuck)
	}
}

func fillCleanups(tb testing.TB, s *SQLite, n int) {
	tb.Helper()
	if _, err := s.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO file_cleanups SELECT printf('%022d', i), 0, 0 FROM n`, n); err != nil {
		tb.Fatal(err)
	}
}

// One run works through a bounded part of a backlog; the next continues.
func TestCleanUpDueBoundsBacklog(t *testing.T) {
	s, _ := openStore(t)
	const limit = 2 * cleanupBatch
	fillCleanups(t, s, limit+1)
	for _, want := range []int{1, 0} {
		if errs, err := s.cleanUpDue(ctx, t0, limit); err != nil || len(errs) != 0 {
			t.Fatal(errs, err)
		}
		if n := queued(t, s); n != want {
			t.Fatalf("%d cleanups left, want %d", n, want)
		}
	}
}

// A sweep has one budget for queued cleanups and those of secrets it expires,
// and spends it on the oldest. Expiry itself is not held back.
func TestSweepSharesCleanupBudget(t *testing.T) {
	s, _ := openStore(t)
	const old, fresh = 150, 150
	s.maxCleanups = 250 // not a multiple of cleanupBatch
	fillCleanups(t, s, old)
	for range fresh {
		create(t, s, NewSecret{Meta: []byte("m"), ExpiresAt: t0.Add(time.Minute)})
	}
	now := t0.Add(time.Minute)
	if got := mustSweep(t, s, now); len(got) != fresh {
		t.Fatalf("expired %d, want %d", len(got), fresh)
	}
	if n := queued(t, s); n != old+fresh-s.maxCleanups {
		t.Fatalf("%d cleanups left, want %d", n, old+fresh-s.maxCleanups)
	}
	var oldLeft int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM file_cleanups WHERE due_at = 0`).Scan(&oldLeft); err != nil || oldLeft != 0 {
		t.Fatalf("%d old cleanups left, %v", oldLeft, err)
	}
	if got := mustSweep(t, s, now); len(got) != 0 || queued(t, s) != 0 {
		t.Fatalf("second sweep expired %d and left %d cleanups", len(got), queued(t, s))
	}
}

// Newly expired secrets go before a budget's worth of files that keep failing.
func TestStuckBudgetDoesNotStarveExpiry(t *testing.T) {
	s, dir := openStore(t)
	s.maxCleanups = 3
	for i := range s.maxCleanups {
		id := fmt.Sprintf("stuck-%d", i)
		block(t, dir, id)
		if _, err := s.db.Exec(`INSERT INTO file_cleanups VALUES (?, 0, 0)`, id); err != nil {
			t.Fatal(err)
		}
	}
	c := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 1, ExpiresAt: t0.Add(30 * time.Second)})
	upload(t, s, c, "x")
	for _, now := range []time.Time{t0, t0.Add(cleanupRetry)} {
		if _, err := s.Sweep(ctx, now); err == nil {
			t.Fatal("sweep did not report the stuck files")
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "files", c.ID)); !os.IsNotExist(err) {
		t.Fatalf("expired file behind stuck ones not deleted: %v", err)
	}
}

// CleanUp finishes a mixed backlog in bounded steps, oldest first, trying
// stuck and locked files once, and leaves nothing for Sweep to report again.
func TestCleanUpFinishesMixedBacklog(t *testing.T) {
	s, dir := openStore(t)
	s.maxCleanups = 7
	const old, fresh, stuck = 20, 10, 3
	fillCleanups(t, s, old) // due at 0
	for i := range stuck {
		id := fmt.Sprintf("stuck-%d", i)
		block(t, dir, id)
		if _, err := s.db.Exec(`INSERT INTO file_cleanups VALUES (?, 0, 0)`, id); err != nil {
			t.Fatal(err)
		}
	}
	defer s.lockUpload("locked")()
	if _, err := s.db.Exec(`INSERT INTO file_cleanups VALUES ('locked', 0, 0)`); err != nil {
		t.Fatal(err)
	}
	now := t0.Add(time.Minute)
	for range fresh {
		c := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 1, ExpiresAt: now})
		upload(t, s, c, "x")
	}
	due := func(cond string) (n int) {
		t.Helper()
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM file_cleanups WHERE due_at <= ? AND `+cond, ms(now)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	got, err := s.Sweep(ctx, now)
	if len(got) != fresh {
		t.Fatalf("expired %d, want %d", len(got), fresh)
	}
	const total = old + stuck + 1 + fresh
	fileErrs := 0
	count := func(err error) {
		if err != nil {
			fileErrs += strings.Count(err.Error(), "\n") + 1
		}
	}
	count(err)
	left := total - s.maxCleanups
	for more, calls := true, 0; more; calls++ {
		if calls > total {
			t.Fatal("CleanUp keeps asking for more")
		}
		if n := due("1"); n != left {
			t.Fatalf("%d due after %d calls, want %d", n, calls, left)
		}
		if due("due_at = 0") > 0 && due("due_at > 0") != fresh {
			t.Fatal("newer cleanups ran before older ones")
		}
		more, err = s.CleanUp(ctx, now)
		count(err)
		left = max(left-s.maxCleanups, 0)
		if more != (left > 0) {
			t.Fatalf("more = %v with %d left", more, left)
		}
	}
	if fileErrs != stuck {
		t.Errorf("%d file errors, want each stuck file once: %d", fileErrs, stuck)
	}
	if n := queued(t, s); n != stuck+1 {
		t.Errorf("%d cleanups queued, want the stuck and locked %d", n, stuck+1)
	}
	if got := mustSweep(t, s, now); len(got) != 0 {
		t.Errorf("reported again: %+v", got)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	fillCleanups(t, s, 1)
	if more, err := s.CleanUp(cancelled, now); more || !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled CleanUp = %v, %v", more, err)
	}
}

// A file locked during one sweep is deleted by the next, a minute later,
// even if its tick comes slightly early.
func TestLockedCleanupIsRetriedByNextSweep(t *testing.T) {
	s, dir := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 1, ExpiresAt: t0.Add(time.Minute)})
	upload(t, s, c, "x")
	now := t0.Add(time.Minute)
	unlock := s.lockUpload(c.ID)
	mustSweep(t, s, now)
	unlock()
	wantFiles(t, dir, c.ID)
	mustSweep(t, s, now.Add(time.Minute-100*time.Millisecond))
	wantFiles(t, dir)
}

// ReadFile marks a failure to delete the sent file, and only that.
func TestReadFileMarksCleanupFailure(t *testing.T) {
	errSync := errors.New("sync failed")
	open := func(t *testing.T) (s *SQLite, dir, id, token string) {
		s, dir = openStore(t)
		c := create(t, s, NewSecret{Meta: []byte("m"), OneTime: true, HasFile: true, FileSize: 1})
		upload(t, s, c, "x")
		o, err := s.OpenSecret(ctx, c.ID, kver, ver, t0)
		if err != nil {
			t.Fatal(err)
		}
		return s, dir, c.ID, o.DownloadToken
	}
	for _, name := range []string{"remove", "sync"} {
		t.Run(name, func(t *testing.T) {
			s, dir, id, token := open(t)
			if name == "remove" {
				block(t, dir, id)
			} else {
				s.syncDir = func(string) error { return errSync }
			}
			got, err := readFile(s, id, token, t0)
			wantErr(t, err, ErrFileCleanup)
			if got != "x" || strings.Contains(err.Error(), id) || name == "sync" && !errors.Is(err, errSync) {
				t.Fatalf("read %q, %v", got, err)
			}
			if n := queued(t, s); n != 1 {
				t.Fatalf("%d cleanups queued, want 1", n)
			}
			_, err = readFile(s, id, token, t0)
			wantErr(t, err, ErrNotFound)
		})
	}
	t.Run("copy", func(t *testing.T) {
		s, dir, id, token := open(t)
		block(t, dir, id)
		if err := s.ReadFile(ctx, id, token, &failingWriter{n: 3}, at(t0)); err == nil || errors.Is(err, ErrFileCleanup) {
			t.Fatalf("failed copy = %v", err)
		}
	})
}

// fillDownloads adds live download tokens valid past t0, and 10 expired ones.
func fillDownloads(tb testing.TB, s *SQLite, live int) {
	tb.Helper()
	c, err := s.CreateSecret(ctx, NewSecret{Meta: []byte("m"), Verifier: ver, KeyVerifier: kver, HasFile: true, ExpiresAt: t0.Add(time.Hour)}, t0)
	if err != nil {
		tb.Fatal(err)
	}
	if _, err := s.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1 + 10)
		INSERT INTO downloads (token_hash, secret_id, expires_at) SELECT printf('%032d', i), ?2, ?3 + iif(i <= 10, -i, i) FROM n`,
		live, c.ID, ms(t0)); err != nil {
		tb.Fatal(err)
	}
}

// Dropping the few expired tokens must not read the live ones.
func TestDropExpiredDownloadsUsesIndex(t *testing.T) {
	s, _ := openStore(t)
	fillDownloads(t, s, 5000)
	for _, prepare := range []string{"SELECT 1", "ANALYZE"} {
		if _, err := s.db.Exec(prepare); err != nil {
			t.Fatal(err)
		}
		var id, parent, unused int
		var plan string
		if err := s.db.QueryRow("EXPLAIN QUERY PLAN "+dropExpiredDownloads, ms(t0)).Scan(&id, &parent, &unused, &plan); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(plan, "SEARCH") || !strings.Contains(plan, "downloads_expires_at") {
			t.Errorf("after %s: plan = %s", prepare, plan)
		}
	}
	mustSweep(t, s, t0)
	var left int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM downloads`).Scan(&left); err != nil || left != 5000 {
		t.Fatalf("%d tokens left, %v; want 5000", left, err)
	}
}

func TestDueCleanupsUsesIndex(t *testing.T) {
	s, _ := openStore(t)
	var id, parent, unused int
	var plan string
	if err := s.db.QueryRow("EXPLAIN QUERY PLAN "+dueCleanups, ms(t0), cleanupBatch).Scan(&id, &parent, &unused, &plan); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan, "SEARCH") || !strings.Contains(plan, "file_cleanups_due_at") {
		t.Fatalf("plan = %s", plan)
	}
}

// A sweep with nothing to do, however many files were downloaded before.
func BenchmarkSweepSteady(b *testing.B) {
	for _, spent := range []int{0, 50_000} {
		b.Run(fmt.Sprintf("spent=%d", spent), func(b *testing.B) {
			s, _ := openStore(b)
			if _, err := s.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i <= ?1)
				INSERT INTO secrets (id, state, verifier_hash, key_verifier_hash, status_hash, one_time, has_file, created_at, expires_at, opened_at)
				SELECT printf('%022d', i), 'opened', zeroblob(32), zeroblob(32), zeroblob(32), 1, 1, ?2, ?2 + 86400000, ?2
				FROM n WHERE i <= ?1`, spent, ms(t0)); err != nil {
				b.Fatal(err)
			}
			for b.Loop() {
				if _, err := s.Sweep(ctx, t0); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// A sweep with nothing to do while many download tokens are live.
func BenchmarkSweepLiveDownloads(b *testing.B) {
	s, _ := openStore(b)
	fillDownloads(b, s, 50_000)
	for b.Loop() {
		if _, err := s.Sweep(ctx, t0); err != nil {
			b.Fatal(err)
		}
	}
}

// A sweep deleting a full backlog.
func BenchmarkSweepBacklog(b *testing.B) {
	s, _ := openStore(b)
	for b.Loop() {
		b.StopTimer()
		fillCleanups(b, s, maxCleanups)
		b.StartTimer()
		if _, err := s.Sweep(ctx, t0); err != nil {
			b.Fatal(err)
		}
	}
}
