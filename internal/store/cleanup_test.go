package store

import (
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Tests for deleting files durably: a deletion that fails or is interrupted
// is retried by later sweeps, and never reaches a file still in use.

// block makes deleting id's files fail until the returned func is called.
func block(t *testing.T, dir, id string) func() {
	t.Helper()
	part := filepath.Join(dir, "files", id+".part")
	if err := os.MkdirAll(filepath.Join(part, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := os.RemoveAll(part); err != nil {
			t.Fatal(err)
		}
		// What a failed deletion leaves behind.
		for _, p := range []string{part, filepath.Join(dir, "files", id)} {
			if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func wantFiles(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, "files"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if len(got) != len(want) {
		t.Fatalf("files = %v, want %v", got, want)
	}
	for _, w := range want {
		if _, err := os.Stat(filepath.Join(dir, "files", w)); err != nil {
			t.Fatalf("files = %v, want %v", got, want)
		}
	}
}

func mustSweep(t *testing.T, s *SQLite, now time.Time) []Expired {
	t.Helper()
	got, err := s.Sweep(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// respondFile answers request id with a one-byte file and returns its upload.
func respondFile(t *testing.T, s *SQLite, id string, now time.Time) Created {
	t.Helper()
	ns := NewSecret{Meta: pwMeta, Verifier: ver, KeyVerifier: kver, EphPub: []byte("eph"), HasFile: true, FileSize: 1}
	a, err := s.Respond(ctx, id, []byte("proof"), ns, at(now))
	if err != nil {
		t.Fatal(err)
	}
	return Created{ID: id, UploadToken: a.UploadToken}
}

func TestFailedFileDeletionIsRetried(t *testing.T) {
	file := func(oneTime bool) func(*testing.T, *SQLite) (Created, func() error) {
		return func(t *testing.T, s *SQLite) (Created, func() error) {
			c := create(t, s, NewSecret{Meta: pwMeta, OneTime: oneTime, HasFile: true, FileSize: 1})
			upload(t, s, c, "x")
			return c, nil
		}
	}
	cases := map[string]func(t *testing.T, s *SQLite) (Created, func() error){
		"burned by creator": func(t *testing.T, s *SQLite) (Created, func() error) {
			c, _ := file(false)(t, s)
			return c, func() error { _, _, err := s.Burn(ctx, c.ID, c.StatusToken, t0); return err }
		},
		"burned by attempts": func(t *testing.T, s *SQLite) (Created, func() error) {
			c, _ := file(false)(t, s)
			return c, func() (err error) {
				for range MaxFailedAttempts {
					_, err = s.OpenSecret(ctx, c.ID, kver, []byte("wrong"), t0)
				}
				if errors.Is(err, errCommitted) {
					return err
				}
				return nil
			}
		},
		"burned request": func(t *testing.T, s *SQLite) (Created, func() error) {
			r := newReq(t, s, t0.Add(time.Hour))
			c := respondFile(t, s, r.ID, t0)
			upload(t, s, c, "x")
			return c, func() error { _, _, err := s.BurnRequest(ctx, r.ID, r.ManageToken, t0); return err }
		},
		"downloaded": func(t *testing.T, s *SQLite) (Created, func() error) {
			c, _ := file(true)(t, s)
			o, err := s.OpenSecret(ctx, c.ID, kver, ver, t0)
			if err != nil {
				t.Fatal(err)
			}
			return c, func() error { _, err := readFile(s, c.ID, o.DownloadToken, t0); return err }
		},
		"expired": func(t *testing.T, s *SQLite) (Created, func() error) {
			c, _ := file(false)(t, s)
			return c, func() error { _, err := s.Sweep(ctx, t0.Add(time.Hour)); return err }
		},
	}
	for name, setup := range cases {
		for _, tombstoneGone := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, tombstone gone %v", name, tombstoneGone), func(t *testing.T) {
				s, dir := openStore(t)
				c, act := setup(t, s)
				unblock := block(t, dir, c.ID)
				if err := act(); err == nil {
					t.Fatal("deleting blocked files succeeded")
				}
				now := t0.Add(2 * time.Hour)
				if tombstoneGone {
					now = t0.Add(26 * time.Hour)
				}
				if _, err := s.Sweep(ctx, now); err == nil {
					t.Fatal("sweep did not report the blocked files")
				}
				unblock()
				s.Close()
				s, err := Open(dir)
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				if got := mustSweep(t, s, now.Add(2*time.Minute)); len(got) != 0 {
					t.Fatalf("retry reported %+v", got)
				}
				wantFiles(t, dir)
			})
		}
	}
}

// The download token outlives the secret, and so does its file.
func TestOpenedFileSurvivesSecretExpiry(t *testing.T) {
	s, dir := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("m"), OneTime: true, HasFile: true, FileSize: 1, ExpiresAt: t0.Add(time.Minute)})
	upload(t, s, c, "x")
	o, err := s.OpenSecret(ctx, c.ID, kver, ver, t0)
	if err != nil {
		t.Fatal(err)
	}
	last := t0.Add(DownloadTTL - time.Millisecond)
	mustSweep(t, s, last)
	if err := s.ReadFile(ctx, c.ID, o.DownloadToken, &failingWriter{n: 3}, at(last)); err == nil {
		t.Fatal("ReadFile into failing writer succeeded")
	}
	mustSweep(t, s, last)
	wantFiles(t, dir, c.ID)
	mustSweep(t, s, t0.Add(DownloadTTL))
	wantFiles(t, dir)
}

// hookReader calls hook during the read, then yields one byte.
type hookReader struct{ hook func() }

func (r *hookReader) Read(p []byte) (int, error) {
	if r.hook == nil {
		return 0, io.EOF
	}
	r.hook()
	r.hook = nil
	return copy(p, "x"), nil
}

// A slow part holds up neither a burn nor a sweep, and leaves no file behind.
func TestBurnAndSweepDuringSlowPart(t *testing.T) {
	s, dir := openStore(t)
	burned := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 1})
	stalled := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 1, ExpiresAt: t0.Add(3 * time.Hour)})
	other := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 1})
	upload(t, s, other, "x")

	if err := s.AppendPart(ctx, burned.ID, burned.UploadToken, 0, &hookReader{func() {
		if _, ok, err := s.Burn(ctx, burned.ID, burned.StatusToken, t0); err != nil || !ok {
			t.Errorf("burn = %v, %v", ok, err)
		}
	}}, t0); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendPart(ctx, stalled.ID, stalled.UploadToken, 0, &hookReader{func() {
		if got := mustSweep(t, s, t0.Add(time.Hour)); len(got) != 2 {
			t.Errorf("sweep reported %+v, want 2", got)
		}
		wantFiles(t, dir, stalled.ID+".part")
	}}, t0); err != nil {
		t.Fatal(err)
	}
	wantErr(t, complete(s, stalled.ID, stalled.UploadToken, t0), ErrNotFound)
	mustSweep(t, s, t0.Add(time.Hour+2*time.Minute))
	wantFiles(t, dir)
}

// A burn racing the end of an upload stays burned.
func TestCompleteDoesNotReviveBurnedSecret(t *testing.T) {
	s, dir := openStore(t)
	for range 100 {
		c := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 1})
		if err := s.AppendPart(ctx, c.ID, c.UploadToken, 0, strings.NewReader("x"), t0); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Go(func() { s.CompleteUpload(ctx, c.ID, c.UploadToken, at(t0)) })
		wg.Go(func() {
			if _, burned, err := s.Burn(ctx, c.ID, c.StatusToken, t0); err != nil || !burned {
				t.Errorf("burn = %v, %v", burned, err)
			}
		})
		wg.Wait()
		if st, err := s.Status(ctx, c.ID, c.StatusToken, t0); err != nil || st.State != "burned" {
			t.Fatalf("status = %+v, %v", st, err)
		}
	}
	mustSweep(t, s, t0.Add(time.Minute))
	wantFiles(t, dir)
}

// An upload interrupted between moving its file into place and saving that it
// is available can still be completed, whatever is sent in between.
func TestCompleteUploadAfterInterruption(t *testing.T) {
	s, dir := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 1})
	if err := s.AppendPart(ctx, c.ID, c.UploadToken, 0, strings.NewReader("x"), t0); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "files", c.ID)
	if err := os.Rename(path+".part", path); err != nil {
		t.Fatal(err)
	}
	wantErr(t, s.AppendPart(ctx, c.ID, c.UploadToken, 1, strings.NewReader("y"), t0), ErrTooLarge)
	for range 2 {
		if _, err := s.CompleteUpload(ctx, c.ID, c.UploadToken, at(t0)); err != nil {
			t.Fatal(err)
		}
	}
	o, err := s.OpenSecret(ctx, c.ID, kver, ver, t0)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := readFile(s, c.ID, o.DownloadToken, t0); err != nil || got != "x" {
		t.Fatalf("file = %q, %v", got, err)
	}
	wantFiles(t, dir, c.ID)
}

// A completed upload has exactly the declared bytes on disk, whether complete
// moves the file or finds it moved by an earlier, interrupted complete.
func TestCompleteUploadChecksFileSize(t *testing.T) {
	for _, moved := range []bool{false, true} {
		for content, want := range map[string]error{"": ErrSizeMismatch, "ab": ErrSizeMismatch, "abcd": ErrSizeMismatch, "abc": nil} {
			t.Run(fmt.Sprintf("moved %v, %q", moved, content), func(t *testing.T) {
				s, dir := openStore(t)
				c := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 3})
				if err := s.AppendPart(ctx, c.ID, c.UploadToken, 0, strings.NewReader("abc"), t0); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(dir, "files", c.ID)
				if err := os.WriteFile(path+".part", []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
				if moved {
					if err := os.Rename(path+".part", path); err != nil {
						t.Fatal(err)
					}
				}
				// A stray part must not pad the file to the right size.
				wantErr(t, s.AppendPart(ctx, c.ID, c.UploadToken, 1, strings.NewReader("x"), t0), ErrTooLarge)
				wantErr(t, complete(s, c.ID, c.UploadToken, t0), want)
				state := "available"
				if want != nil {
					state = "pending"
				}
				if st, err := s.Status(ctx, c.ID, c.StatusToken, t0); err != nil || st.State != state {
					t.Fatalf("status = %+v, %v; want %s", st, err, state)
				}
			})
		}
	}
}

// A crash while writing a part leaves bytes the database doesn't count; a
// power loss can lose bytes it does.
func TestAppendPartAfterCrash(t *testing.T) {
	s, dir := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 4})
	part := filepath.Join(dir, "files", c.ID+".part")
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(part, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AppendPart(ctx, c.ID, c.UploadToken, 0, strings.NewReader("a"), t0); err != nil {
		t.Fatal(err)
	}
	write("")
	if err := s.AppendPart(ctx, c.ID, c.UploadToken, 1, strings.NewReader("b"), t0); err == nil {
		t.Fatal("appended after lost bytes")
	}
	write("aJUNKJUNK")
	for i, p := range []string{"b", "cd"} {
		if err := s.AppendPart(ctx, c.ID, c.UploadToken, i+1, strings.NewReader(p), t0); err != nil {
			t.Fatal(err)
		}
	}
	if b, err := os.ReadFile(part); err != nil || string(b) != "abcd" {
		t.Fatalf("part file = %q, %v", b, err)
	}
	if _, err := s.CompleteUpload(ctx, c.ID, c.UploadToken, at(t0)); err != nil {
		t.Fatal(err)
	}
}

// Until the directory is synced, a power loss can bring deleted files back:
// the cleanup stays queued and is retried though the files are gone.
func TestFailedSyncIsRetried(t *testing.T) {
	errSync := errors.New("sync failed")
	file := func(t *testing.T, s *SQLite, oneTime bool) Created {
		c := create(t, s, NewSecret{Meta: pwMeta, OneTime: oneTime, HasFile: true, FileSize: 1})
		upload(t, s, c, "x")
		return c
	}
	cases := map[string]func(t *testing.T, s *SQLite) func() error{
		"burned": func(t *testing.T, s *SQLite) func() error {
			c := file(t, s, false)
			return func() error { _, _, err := s.Burn(ctx, c.ID, c.StatusToken, t0); return err }
		},
		"burned request": func(t *testing.T, s *SQLite) func() error {
			r := newReq(t, s, t0.Add(time.Hour))
			upload(t, s, respondFile(t, s, r.ID, t0), "x")
			return func() error { _, _, err := s.BurnRequest(ctx, r.ID, r.ManageToken, t0); return err }
		},
		"downloaded": func(t *testing.T, s *SQLite) func() error {
			c := file(t, s, true)
			o, err := s.OpenSecret(ctx, c.ID, kver, ver, t0)
			if err != nil {
				t.Fatal(err)
			}
			return func() error { _, err := readFile(s, c.ID, o.DownloadToken, t0); return err }
		},
		"expired": func(t *testing.T, s *SQLite) func() error {
			file(t, s, false)
			return func() error { _, err := s.Sweep(ctx, t0.Add(time.Hour)); return err }
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			s, dir := openStore(t)
			act := setup(t, s)
			s.syncDir = func(string) error { return errSync }
			wantErr(t, act(), errSync)
			wantFiles(t, dir)
			now := t0.Add(2 * time.Hour)
			_, err := s.Sweep(ctx, now)
			wantErr(t, err, errSync)
			if n := queued(t, s); n != 1 {
				t.Fatalf("%d cleanups queued, want 1", n)
			}
			s.syncDir = syncDir
			mustSweep(t, s, now.Add(cleanupRetry))
			if n := queued(t, s); n != 0 {
				t.Fatalf("%d cleanups queued, want 0", n)
			}
		})
	}
}

func TestUploadAndReplacementRetryFailedSync(t *testing.T) {
	errSync := errors.New("sync failed")
	fail := func(string) error { return errSync }
	s, dir := openStore(t)
	r := newReq(t, s, t0.Add(time.Hour))
	c := respondFile(t, s, r.ID, t0)
	if err := s.AppendPart(ctx, r.ID, c.UploadToken, 0, strings.NewReader("o"), t0); err != nil {
		t.Fatal(err)
	}

	s.syncDir = fail
	ns := NewSecret{Meta: pwMeta, Verifier: ver, KeyVerifier: kver, EphPub: []byte("eph"), HasFile: true, FileSize: 1}
	for range 2 {
		_, err := s.Respond(ctx, r.ID, []byte("proof"), ns, at(t0))
		wantErr(t, err, errSync)
		if n := queued(t, s); n != 1 {
			t.Fatalf("%d cleanups queued, want 1", n)
		}
	}
	s.syncDir = syncDir
	c = respondFile(t, s, r.ID, t0)
	if n := queued(t, s); n != 0 {
		t.Fatalf("%d cleanups queued, want 0", n)
	}

	if err := s.AppendPart(ctx, r.ID, c.UploadToken, 0, strings.NewReader("n"), t0); err != nil {
		t.Fatal(err)
	}
	s.syncDir = fail
	for range 2 {
		wantErr(t, complete(s, r.ID, c.UploadToken, t0), errSync)
	}
	s.syncDir = syncDir
	if _, err := s.CompleteUpload(ctx, r.ID, c.UploadToken, at(t0)); err != nil {
		t.Fatal(err)
	}
	wantFiles(t, dir, r.ID)
}

func TestSyncDir(t *testing.T) {
	dir := t.TempDir()
	if err := syncDir(dir); err != nil {
		t.Errorf("sync of a directory: %v", err)
	}
	if runtime.GOOS != "windows" {
		wantErr(t, syncDir(filepath.Join(dir, "missing")), os.ErrNotExist)
	}
	for _, err := range []error{syscall.EINVAL, syscall.ENOTSUP, errors.ErrUnsupported} {
		if got := ignoreUnsupported(&os.PathError{Op: "sync", Path: dir, Err: err}); got != nil {
			t.Errorf("%v reported: %v", err, got)
		}
	}
	wantErr(t, ignoreUnsupported(&os.PathError{Op: "sync", Path: dir, Err: syscall.EIO}), syscall.EIO)
}

// Burn, like Status, treats an upload as over from UploadWindow on, swept or not.
func TestBurnOfStalledUpload(t *testing.T) {
	s, _ := openStore(t)
	for at, want := range map[time.Duration]bool{UploadWindow - time.Millisecond: true, UploadWindow: false} {
		c := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 1, ExpiresAt: t0.Add(48 * time.Hour)})
		st, burned, err := s.Burn(ctx, c.ID, c.StatusToken, t0.Add(at))
		if err != nil || burned != want {
			t.Errorf("burn after %v = %+v, %v, %v; want %v", at, st, burned, err, want)
		}
		state := "expired"
		if want {
			state = "burned"
		}
		if st, err := s.Status(ctx, c.ID, c.StatusToken, t0.Add(at)); err != nil || st.State != state {
			t.Errorf("status after burn at %v = %+v, %v; want %s", at, st, err, state)
		}
	}
	if got := mustSweep(t, s, t0.Add(UploadWindow)); len(got) != 1 {
		t.Errorf("sweep reported %+v, want the stalled upload", got)
	}

	// A finished upload can be burned at any age.
	c := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 1, ExpiresAt: t0.Add(48 * time.Hour)})
	upload(t, s, c, "x")
	if _, burned, err := s.Burn(ctx, c.ID, c.StatusToken, t0.Add(2*UploadWindow)); err != nil || !burned {
		t.Errorf("burn of finished upload = %v, %v", burned, err)
	}
}

// A replacement that can't delete the old answer's file fails, can be
// retried, and is then left alone by the old answer's cleanup.
func TestReplacementAfterFailedDeletion(t *testing.T) {
	s, dir := openStore(t)
	r := newReq(t, s, t0.Add(48*time.Hour))
	old := respondFile(t, s, r.ID, t0)
	unblock := block(t, dir, r.ID)
	ns := NewSecret{Meta: pwMeta, Verifier: ver, KeyVerifier: kver, EphPub: []byte("eph"), HasFile: true, FileSize: 1}
	if _, err := s.Respond(ctx, r.ID, []byte("proof"), ns, at(t0)); err == nil {
		t.Fatal("respond over blocked files succeeded")
	}
	unblock()
	c := respondFile(t, s, r.ID, t0)
	wantErr(t, s.AppendPart(ctx, r.ID, old.UploadToken, 0, strings.NewReader("o"), t0), ErrNotFound)
	upload(t, s, c, "n")
	mustSweep(t, s, t0.Add(2*time.Hour))
	wantFiles(t, dir, r.ID)
}

// Status agrees with the upload endpoints and the sweep on when an upload ends.
func TestStatusOfStalledUpload(t *testing.T) {
	s, _ := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 1, ExpiresAt: t0.Add(48 * time.Hour)})
	for at, want := range map[time.Duration]string{UploadWindow - time.Millisecond: "pending", UploadWindow: "expired"} {
		if st, err := s.Status(ctx, c.ID, c.StatusToken, t0.Add(at)); err != nil || st.State != want {
			t.Errorf("status after %v = %+v, %v; want %s", at, st, err, want)
		}
	}
}

// Files left by versions before migration 007 are deleted, except those in use.
func TestMigrationSchedulesOldFiles(t *testing.T) {
	for _, version := range []int{5, 6} {
		t.Run(fmt.Sprintf("from %03d", version), func(t *testing.T) { testMigrationFrom(t, version) })
	}
}

func testMigrationFrom(t *testing.T, version int) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(filepath.Join(dir, "files"), 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "repass.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	names := []string{"001_init", "002_burn_reason", "003_requests", "004_sessions", "005_request_notify", "006_due_secrets_indexes"}[:version]
	for _, n := range names {
		body, err := migrations.ReadFile("migrations/" + n + ".sql")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(string(body)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(fmt.Sprintf("PRAGMA user_version = %d", len(names))); err != nil {
		t.Fatal(err)
	}
	for id, state := range map[string]string{
		"live": "opened", "spent": "opened", "burned": "burned", "expired": "expired", "available": "available", "pending": "pending",
	} {
		if _, err := db.Exec(`INSERT INTO secrets (id, state, verifier_hash, key_verifier_hash, status_hash, one_time, has_file, created_at, expires_at)
			VALUES (?, ?, x'00', x'00', x'00', 1, 1, ?, ?)`, id, state, ms(t0), ms(t0.Add(48*time.Hour))); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "files", id), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, left := range []time.Duration{5 * time.Minute, 10 * time.Minute} {
		if _, err := db.Exec(`INSERT INTO downloads (token_hash, secret_id, expires_at) VALUES (?, 'live', ?)`,
			hash([]byte(left.String())), ms(t0.Add(left))); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// Overdue since the last token's end where that is known, else since the upgrade.
	rows, err := s.db.Query(`SELECT id, eligible_at FROM file_cleanups`)
	if err != nil {
		t.Fatal(err)
	}
	eligible := map[string]int64{}
	for rows.Next() {
		var id string
		var ms int64
		if err := rows.Scan(&id, &ms); err != nil {
			t.Fatal(err)
		}
		eligible[id] = ms
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(eligible) != 4 || eligible["live"] != ms(t0.Add(10*time.Minute)) {
		t.Fatalf("eligible = %v", eligible)
	}
	for _, id := range []string{"spent", "burned", "expired"} {
		if age := time.Since(time.UnixMilli(eligible[id])); age < 0 || age > time.Minute {
			t.Errorf("%s is overdue for %v right after the upgrade", id, age)
		}
	}
	mustSweep(t, s, t0.Add(9*time.Minute))
	wantFiles(t, dir, "live", "available", "pending")
	mustSweep(t, s, t0.Add(10*time.Minute))
	wantFiles(t, dir, "available", "pending")
}
