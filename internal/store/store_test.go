package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	ctx  = context.Background()
	t0   = time.Unix(1_800_000_000, 0)
	ver  = []byte("verifier-0123456789abcdef0123456")
	kver = []byte("key-verifier-0123456789abcdef012")
	// pwMeta has the password flag (meta byte 1, bit 0) set, so wrong verifiers count.
	pwMeta = []byte{1, 1, 'm'}
)

func openStore(t testing.TB) (*SQLite, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, dir
}

func create(t *testing.T, s *SQLite, ns NewSecret) Created {
	t.Helper()
	if ns.Verifier == nil {
		ns.Verifier = ver
	}
	if ns.KeyVerifier == nil {
		ns.KeyVerifier = kver
	}
	if ns.ExpiresAt.IsZero() {
		ns.ExpiresAt = t0.Add(time.Hour)
	}
	c, err := s.CreateSecret(ctx, ns, t0)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func wantErr(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("err = %v, want %v", got, want)
	}
}

// at is a clock that stands still.
func at(t time.Time) func() time.Time { return func() time.Time { return t } }

func complete(s *SQLite, id, token string, now time.Time) error {
	_, err := s.CompleteUpload(ctx, id, token, at(now))
	return err
}

func TestCreateGeneratesIDsAndTokens(t *testing.T) {
	s, _ := openStore(t)
	a := create(t, s, NewSecret{Meta: []byte("m")})
	b := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 10})
	if len(a.ID) != 22 || len(a.StatusToken) != 43 || a.UploadToken != "" {
		t.Fatalf("text secret ids: %+v", a)
	}
	if a.ID == b.ID || len(b.UploadToken) != 43 {
		t.Fatalf("file secret ids: %+v", b)
	}
}

func TestOneTimeOpensOnce(t *testing.T) {
	s, _ := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("ct"), OneTime: true})
	o, err := s.OpenSecret(ctx, c.ID, kver, ver, t0)
	if err != nil || string(o.Meta) != "ct" || !o.OneTime || o.DownloadToken != "" {
		t.Fatalf("first open = %+v, %v", o, err)
	}
	_, err = s.OpenSecret(ctx, c.ID, kver, ver, t0)
	wantErr(t, err, ErrNotFound)
}

func TestReusableSecretCountsOpens(t *testing.T) {
	s, _ := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("ct")})
	for range 2 {
		if _, err := s.OpenSecret(ctx, c.ID, kver, ver, t0); err != nil {
			t.Fatal(err)
		}
	}
	st, err := s.Status(ctx, c.ID, c.StatusToken, t0)
	if err != nil || st.OpenCount != 2 || st.State != "available" || st.OpenedAt == nil {
		t.Fatalf("status = %+v, %v", st, err)
	}
}

func TestOneTimeConcurrentOpenExactlyOneWins(t *testing.T) {
	s, _ := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("ct"), OneTime: true})
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins, notFound := 0, 0
	for range 50 {
		wg.Go(func() {
			_, err := s.OpenSecret(ctx, c.ID, kver, ver, t0)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				wins++
			case errors.Is(err, ErrNotFound):
				notFound++
			default:
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
	wg.Wait()
	if wins != 1 || notFound != 49 {
		t.Fatalf("wins=%d notFound=%d, want 1 and 49", wins, notFound)
	}
}

func TestWrongKeyIsNotCountedAndDoesNotConsume(t *testing.T) {
	s, _ := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("ct"), OneTime: true})
	for i := 0; i < 2*MaxFailedAttempts; i++ {
		_, err := s.OpenSecret(ctx, c.ID, []byte("wrong"), ver, t0)
		wantErr(t, err, ErrWrongKey)
	}
	if _, err := s.OpenSecret(ctx, c.ID, kver, ver, t0); err != nil {
		t.Fatalf("correct open after wrong keys: %v", err)
	}
}

// A secret without a password (meta flags bit 0 clear) has no password to get
// wrong: a bad verifier is a wrong key, is not counted, and cannot burn it.
func TestWrongVerifierWithoutPasswordIsNotCounted(t *testing.T) {
	s, _ := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte{1, 0, 'c', 't'}})
	for i := 0; i < 2*MaxFailedAttempts; i++ {
		_, err := s.OpenSecret(ctx, c.ID, kver, []byte("wrong"), t0)
		wantErr(t, err, ErrWrongKey)
	}
	if st, err := s.Status(ctx, c.ID, c.StatusToken, t0); err != nil || st.State != "available" || st.FailedAttempts != 0 {
		t.Fatalf("status = %+v, %v", st, err)
	}
	if _, err := s.OpenSecret(ctx, c.ID, kver, ver, t0); err != nil {
		t.Fatalf("correct open after wrong verifiers: %v", err)
	}
}

func TestWrongPasswordDoesNotConsume(t *testing.T) {
	s, _ := openStore(t)
	c := create(t, s, NewSecret{Meta: pwMeta, OneTime: true})
	for i := 0; i < MaxFailedAttempts-1; i++ {
		_, err := s.OpenSecret(ctx, c.ID, kver, []byte("wrong"), t0)
		wantErr(t, err, ErrWrongPassword)
	}
	if _, err := s.OpenSecret(ctx, c.ID, kver, ver, t0); err != nil {
		t.Fatalf("correct open after %d wrong passwords: %v", MaxFailedAttempts-1, err)
	}
}

// The 10th wrong password burns the secret, including its file.
func TestWrongPasswordLimitBurns(t *testing.T) {
	s, dir := openStore(t)
	c := create(t, s, NewSecret{Meta: pwMeta, HasFile: true, FileSize: 1})
	upload(t, s, c, "x")
	for i := 0; i < MaxFailedAttempts; i++ {
		_, err := s.OpenSecret(ctx, c.ID, kver, []byte("wrong"), t0)
		wantErr(t, err, ErrWrongPassword)
	}
	_, err := s.OpenSecret(ctx, c.ID, kver, ver, t0)
	wantErr(t, err, ErrNotFound)
	st, err := s.Status(ctx, c.ID, c.StatusToken, t0)
	if err != nil || st.State != "burned" || st.BurnReason != "attempts" || st.FailedAttempts != MaxFailedAttempts {
		t.Fatalf("status = %+v, %v", st, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "files", c.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("burned file still present: %v", err)
	}
}

func TestUnknownIDNotFound(t *testing.T) {
	s, _ := openStore(t)
	_, err := s.OpenSecret(ctx, "AAAAAAAAAAAAAAAAAAAAAA", kver, ver, t0)
	wantErr(t, err, ErrNotFound)
}

func TestExpiry(t *testing.T) {
	s, _ := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("ct"), ExpiresAt: t0.Add(time.Hour)})
	_, err := s.OpenSecret(ctx, c.ID, kver, ver, t0.Add(time.Hour))
	wantErr(t, err, ErrNotFound)
	st, err := s.Status(ctx, c.ID, c.StatusToken, t0.Add(time.Hour))
	if err != nil || st.State != "expired" {
		t.Fatalf("status before sweep = %+v, %v", st, err)
	}
}

func upload(t *testing.T, s *SQLite, c Created, parts ...string) {
	t.Helper()
	for i, p := range parts {
		if err := s.AppendPart(ctx, c.ID, c.UploadToken, i, strings.NewReader(p), t0); err != nil {
			t.Fatalf("part %d: %v", i, err)
		}
	}
	if _, err := s.CompleteUpload(ctx, c.ID, c.UploadToken, at(t0)); err != nil {
		t.Fatal(err)
	}
}

func readFile(s *SQLite, id, token string, now time.Time) (string, error) {
	var buf bytes.Buffer
	err := s.ReadFile(ctx, id, token, &buf, at(now))
	return buf.String(), err
}

func TestFileUploadAndRead(t *testing.T) {
	s, _ := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 10})
	upload(t, s, c, "hello", "world")
	o, err := s.OpenSecret(ctx, c.ID, kver, ver, t0)
	if err != nil || !o.HasFile || o.FileSize != 10 || o.DownloadToken == "" {
		t.Fatalf("open = %+v, %v", o, err)
	}
	for range 2 { // reusable secrets can be downloaded repeatedly
		if got, err := readFile(s, c.ID, o.DownloadToken, t0); err != nil || got != "helloworld" {
			t.Fatalf("ReadFile = %q, %v", got, err)
		}
	}
	_, err = readFile(s, c.ID, "bogus", t0)
	wantErr(t, err, ErrNotFound)
	_, err = readFile(s, c.ID, o.DownloadToken, t0.Add(15*time.Minute))
	wantErr(t, err, ErrNotFound)
}

func TestPendingUploadNotOpenable(t *testing.T) {
	s, _ := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 4})
	_, err := s.OpenSecret(ctx, c.ID, kver, ver, t0)
	wantErr(t, err, ErrNotFound)
}

func TestUploadErrors(t *testing.T) {
	s, _ := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 6})
	wantErr(t, s.AppendPart(ctx, c.ID, c.UploadToken, 1, strings.NewReader("abc"), t0), ErrOutOfOrder)
	wantErr(t, s.AppendPart(ctx, c.ID, "bogus", 0, strings.NewReader("abc"), t0), ErrNotFound)
	if err := s.AppendPart(ctx, c.ID, c.UploadToken, 0, strings.NewReader("abc"), t0); err != nil {
		t.Fatal(err)
	}
	wantErr(t, s.AppendPart(ctx, c.ID, c.UploadToken, 0, strings.NewReader("abc"), t0), ErrOutOfOrder)
	wantErr(t, complete(s, c.ID, c.UploadToken, t0), ErrSizeMismatch)
	wantErr(t, s.AppendPart(ctx, c.ID, c.UploadToken, 1, strings.NewReader("abcd"), t0), ErrTooLarge)
	// A rejected part leaves the upload where it was.
	if err := s.AppendPart(ctx, c.ID, c.UploadToken, 1, strings.NewReader("def"), t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CompleteUpload(ctx, c.ID, c.UploadToken, at(t0)); err != nil {
		t.Fatal(err)
	}
	o, _ := s.OpenSecret(ctx, c.ID, kver, ver, t0)
	if got, err := readFile(s, c.ID, o.DownloadToken, t0); got != "abcdef" || err != nil {
		t.Fatalf("file = %q, %v", got, err)
	}
	wantErr(t, s.AppendPart(ctx, c.ID, c.UploadToken, 2, strings.NewReader("x"), t0), ErrNotFound)
}

type failingWriter struct{ n int }

func (w *failingWriter) Write(p []byte) (int, error) {
	if w.n+len(p) > 3 {
		return 0, errors.New("disconnected")
	}
	w.n += len(p)
	return len(p), nil
}

func TestOneTimeFileDeletedAfterFullRead(t *testing.T) {
	s, dir := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("m"), OneTime: true, HasFile: true, FileSize: 10})
	upload(t, s, c, "helloworld")
	o, err := s.OpenSecret(ctx, c.ID, kver, ver, t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ReadFile(ctx, c.ID, o.DownloadToken, &failingWriter{}, at(t0)); err == nil {
		t.Fatal("ReadFile into failing writer succeeded")
	}
	if got, err := readFile(s, c.ID, o.DownloadToken, t0); err != nil || got != "helloworld" {
		t.Fatalf("retry after failed copy = %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "files", c.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file still present after full one-time read: %v", err)
	}
	_, err = readFile(s, c.ID, o.DownloadToken, t0)
	wantErr(t, err, ErrNotFound)
}

func TestSweepDeletesUndownloadedOneTimeFile(t *testing.T) {
	s, dir := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("m"), OneTime: true, HasFile: true, FileSize: 1, ExpiresAt: t0.Add(24 * time.Hour)})
	upload(t, s, c, "x")
	if _, err := s.OpenSecret(ctx, c.ID, kver, ver, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sweep(ctx, t0.Add(14*time.Minute)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "files", c.ID)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("file removed while download token still valid: %v", err)
	}
	if _, err := s.Sweep(ctx, t0.Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file not removed after token expiry: %v", err)
	}
}

func TestSweep(t *testing.T) {
	s, dir := openStore(t)
	expiring := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 1, ExpiresAt: t0.Add(time.Hour)})
	upload(t, s, expiring, "x")
	stalled := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 2, ExpiresAt: t0.Add(48 * time.Hour)})
	if err := s.AppendPart(ctx, stalled.ID, stalled.UploadToken, 0, strings.NewReader("y"), t0); err != nil {
		t.Fatal(err)
	}
	living := create(t, s, NewSecret{Meta: []byte("m"), ExpiresAt: t0.Add(48 * time.Hour)})

	expired, err := s.Sweep(ctx, t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(expired) != 2 || !containsAll(expired, expiring.ID, stalled.ID) {
		t.Fatalf("expired = %v, want %s and %s", expired, expiring.ID, stalled.ID)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "files"))
	if len(entries) != 0 {
		t.Fatalf("files left after sweep: %v", entries)
	}
	if st, err := s.Status(ctx, stalled.ID, stalled.StatusToken, t0.Add(time.Hour)); err != nil || st.State != "expired" {
		t.Fatalf("stalled status = %+v, %v", st, err)
	}
	if again, _ := s.Sweep(ctx, t0.Add(time.Hour)); len(again) != 0 {
		t.Fatalf("second sweep re-reported %v", again)
	}
	if _, err := s.OpenSecret(ctx, living.ID, kver, ver, t0.Add(time.Hour)); err != nil {
		t.Fatalf("unexpired secret swept: %v", err)
	}

	// Tombstones disappear 24h after expiry.
	if _, err := s.Sweep(ctx, t0.Add(25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, err = s.Status(ctx, expiring.ID, expiring.StatusToken, t0.Add(25*time.Hour+time.Second))
	wantErr(t, err, ErrNotFound)
}

func containsAll(list []Expired, want ...string) bool {
	for _, w := range want {
		found := false
		for _, l := range list {
			found = found || l.ID == w
		}
		if !found {
			return false
		}
	}
	return true
}

func TestStatusAndBurn(t *testing.T) {
	s, dir := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 1})
	upload(t, s, c, "x")
	_, err := s.Status(ctx, c.ID, "bogus", t0)
	wantErr(t, err, ErrNotFound)
	_, _, err = s.Burn(ctx, c.ID, "bogus", t0)
	wantErr(t, err, ErrNotFound)

	if _, _, err := s.Burn(ctx, c.ID, c.StatusToken, t0); err != nil {
		t.Fatal(err)
	}
	_, err = s.OpenSecret(ctx, c.ID, kver, ver, t0)
	wantErr(t, err, ErrNotFound)
	st, err := s.Status(ctx, c.ID, c.StatusToken, t0)
	if err != nil || st.State != "burned" || st.BurnReason != "creator" || !st.HasFile {
		t.Fatalf("status = %+v, %v", st, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "files", c.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("burned file still present: %v", err)
	}
}

// Wrong passwords are visible on the status page; wrong keys are not counted.
func TestStatusCountsWrongPasswords(t *testing.T) {
	s, _ := openStore(t)
	c := create(t, s, NewSecret{Meta: pwMeta})
	s.OpenSecret(ctx, c.ID, kver, []byte("wrong"), t0)
	s.OpenSecret(ctx, c.ID, kver, []byte("wrong"), t0)
	s.OpenSecret(ctx, c.ID, []byte("wrong key"), ver, t0)
	st, err := s.Status(ctx, c.ID, c.StatusToken, t0)
	if err != nil || st.State != "available" || st.FailedAttempts != 2 || st.BurnReason != "" {
		t.Fatalf("status = %+v, %v", st, err)
	}
}

func TestBurnAfterOpenIsNoop(t *testing.T) {
	s, _ := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("m"), OneTime: true})
	s.OpenSecret(ctx, c.ID, kver, ver, t0)
	if _, _, err := s.Burn(ctx, c.ID, c.StatusToken, t0); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.Status(ctx, c.ID, c.StatusToken, t0); st.State != "opened" {
		t.Fatalf("state = %q, want opened", st.State)
	}
}

func TestConsumedMetaLeavesNoTraceOnDisk(t *testing.T) {
	s, dir := openStore(t)
	canary := []byte("PLAINTEXT-CANARY")
	c := create(t, s, NewSecret{Meta: canary, OneTime: true, ExpiresAt: t0.Add(48 * time.Hour)})
	if _, err := s.OpenSecret(ctx, c.ID, kver, ver, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sweep(ctx, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"repass.db", "repass.db-wal", "repass.db-journal"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if bytes.Contains(b, canary) {
			t.Errorf("%s still contains consumed meta after sweep", name)
		}
	}
}

func TestReopenKeepsData(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := create(t, s, NewSecret{Meta: []byte("m")})
	s.Close()
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.OpenSecret(ctx, c.ID, kver, ver, t0); err != nil {
		t.Fatalf("secret lost across reopen: %v", err)
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("data dir mode = %v, %v", info.Mode().Perm(), err)
	}
}

// A database migrated by a newer version is refused and left as it is.
func TestNewerDatabaseRefused(t *testing.T) {
	s, dir := openStore(t)
	if _, err := s.db.Exec("PRAGMA user_version = 9999"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	for range 2 { // a refusal must not change the version
		s, err := Open(dir)
		if err == nil {
			s.Close()
			t.Fatal("opened a database from a newer version")
		}
		if !strings.Contains(err.Error(), "newer version of repass") {
			t.Fatalf("err = %v", err)
		}
	}
}

// Secrets burned before migration 002 get a reason derived from their attempts.
func TestMigrationBackfillsBurnReason(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "repass.db"))
	if err != nil {
		t.Fatal(err)
	}
	v1, _ := migrations.ReadFile("migrations/001_init.sql")
	if _, err := db.Exec(string(v1) + "; PRAGMA user_version = 1"); err != nil {
		t.Fatal(err)
	}
	for id, failed := range map[string]int{"by-creator": 0, "by-attempts": MaxFailedAttempts} {
		if _, err := db.Exec(`INSERT INTO secrets (id, state, verifier_hash, key_verifier_hash, failed_attempts, status_hash,
			one_time, has_file, created_at, expires_at) VALUES (?, 'burned', x'00', x'00', ?, ?, 1, 0, ?, ?)`,
			id, failed, hash([]byte("tok")), ms(t0), ms(t0.Add(time.Hour))); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for id, want := range map[string]string{"by-creator": "creator", "by-attempts": "attempts"} {
		st, err := s.Status(ctx, id, "tok", t0)
		if err != nil || st.State != "burned" || st.BurnReason != want {
			t.Errorf("%s: status = %+v, %v; want reason %q", id, st, err, want)
		}
	}
}

// Upload locks are dropped once no call holds them, so calls for unknown,
// rejected, or abandoned uploads don't accumulate in memory.
func TestUploadLocksDoNotLeak(t *testing.T) {
	s, _ := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 6})
	wantErr(t, s.AppendPart(ctx, "unknown", "x", 0, strings.NewReader("abc"), t0), ErrNotFound)
	wantErr(t, complete(s, "unknown", "x", t0), ErrNotFound)
	wantErr(t, s.AppendPart(ctx, c.ID, "bogus", 0, strings.NewReader("abc"), t0), ErrNotFound)
	if err := s.AppendPart(ctx, c.ID, c.UploadToken, 0, strings.NewReader("abc"), t0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Burn(ctx, c.ID, c.StatusToken, t0); err != nil {
		t.Fatal(err)
	}
	if n := len(s.uploads); n != 0 {
		t.Fatalf("%d upload locks left", n)
	}
}

// Completing again with the same token succeeds, so a client whose complete
// response was lost can retry. Other tokens, and burned secrets, still fail.
func TestCompleteUploadIsIdempotent(t *testing.T) {
	s, _ := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 3})
	upload(t, s, c, "abc")
	if _, err := s.CompleteUpload(ctx, c.ID, c.UploadToken, at(t0)); err != nil {
		t.Fatalf("second complete: %v", err)
	}
	wantErr(t, complete(s, c.ID, "bogus", t0), ErrNotFound)
	wantErr(t, s.AppendPart(ctx, c.ID, c.UploadToken, 1, strings.NewReader("x"), t0), ErrNotFound)
	if _, _, err := s.Burn(ctx, c.ID, c.StatusToken, t0); err != nil {
		t.Fatal(err)
	}
	wantErr(t, complete(s, c.ID, c.UploadToken, t0), ErrNotFound)
}
