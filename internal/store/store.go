// Package store persists encrypted secrets in SQLite and encrypted files on
// local disk. It never sees plaintext: Meta and file bytes are client
// ciphertext, and every token is stored as its SHA-256.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"repass/internal/events"
)

const (
	DownloadTTL  = 15 * time.Minute // lifetime of a download token
	UploadWindow = time.Hour        // a file upload must complete within this
	TombstoneTTL = 24 * time.Hour   // status stays visible this long after expiry

	MaxFailedAttempts = 10 // wrong passwords before a secret is burned
)

var (
	ErrNotFound      = errors.New("store: not found")
	ErrWrongKey      = errors.New("store: key verifier mismatch")
	ErrWrongPassword = errors.New("store: verifier mismatch")
	ErrOutOfOrder    = errors.New("store: part out of order")
	ErrTooLarge      = errors.New("store: upload exceeds declared size")
	ErrSizeMismatch  = errors.New("store: upload size mismatch")
	ErrAnswered      = errors.New("store: request already answered")
	// ErrBurnedAttempts is the wrong password that burned the secret; it is also ErrWrongPassword.
	ErrBurnedAttempts = fmt.Errorf("%w; secret burned", ErrWrongPassword)
	// ErrFileCleanup is a ReadFile that sent the whole file and revoked its
	// tokens, but failed to delete it; the deletion stays queued for Sweep.
	ErrFileCleanup = errors.New("store: file sent but not deleted yet")
)

//go:embed migrations/*.sql
var migrations embed.FS

// SQLite is the single-instance store.
type SQLite struct {
	db    *sql.DB
	files string

	uploadMu sync.Mutex
	uploads  map[string]*uploadLock // per-secret locks serialising part appends; dropped when unused

	// Replaced by tests.
	syncDir     func(path string) error
	maxCleanups int // tried by one sweep
}

type uploadLock struct {
	sync.Mutex
	refs int // calls holding or waiting for the lock
}

// Open creates dataDir if needed and opens (or initialises) the store in it.
func Open(dataDir string) (*SQLite, error) {
	files := filepath.Join(dataDir, "files")
	if err := os.MkdirAll(files, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dataDir, 0o700); err != nil {
		return nil, err
	}
	dsn := "file:" + filepath.Join(dataDir, "repass.db") +
		"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=secure_delete(ON)&_pragma=foreign_keys(ON)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// One connection serialises every statement and transaction, which makes the
	// check-then-update sequences below atomic. Ceiling: one writer at a time;
	// revisit if profiling shows DB contention (file bytes are copied outside it).
	db.SetMaxOpenConns(1)
	s := &SQLite{db: db, files: files, uploads: map[string]*uploadLock{}, syncDir: syncDir, maxCleanups: maxCleanups}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *SQLite) Close() error { return s.db.Close() }

func (s *SQLite) migrate() error {
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	var current int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&current); err != nil {
		return err
	}
	if current > len(names) {
		return fmt.Errorf("the database was migrated by a newer version of repass (schema %d, this version supports up to %d)", current, len(names))
	}
	for i := current; i < len(names); i++ {
		body, err := migrations.ReadFile(names[i])
		if err != nil {
			return err
		}
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(string(body)); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %s: %w", names[i], err)
		}
		if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", i+1)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

var b64 = base64.RawURLEncoding

func random(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return b64.EncodeToString(b)
}

func hash(s []byte) []byte {
	h := sha256.Sum256(s)
	return h[:]
}

func ms(t time.Time) int64 { return t.UnixMilli() }

func (s *SQLite) filePath(id string) string { return filepath.Join(s.files, id) }

// removeFiles deletes a secret's stored and partial file, ignoring absence.
func (s *SQLite) removeFiles(id string) error {
	for _, p := range []string{s.filePath(id), s.filePath(id) + ".part"} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return hideID(id, err)
		}
	}
	return nil
}

// idHidden is an error whose message shows an id_hash in place of the raw id.
type idHidden struct {
	msg string
	err error
}

func (e idHidden) Error() string { return e.msg }
func (e idHidden) Unwrap() error { return e.err }

// hideID replaces id in err's message (file errors carry the path, which is
// the id) with its id_hash, so logged errors never show a raw id.
func hideID(id string, err error) error {
	if err == nil || id == "" {
		return err
	}
	return idHidden{strings.ReplaceAll(err.Error(), id, events.IDHash(id)), err}
}

type NewSecret struct {
	Meta        []byte
	Verifier    []byte
	KeyVerifier []byte
	OneTime     bool
	ExpiresAt   time.Time
	HasFile     bool
	FileSize    int64 // ciphertext bytes the upload must total
	NotifyEmail string
	EphPub      []byte // set only for a request's answer
}

type Created struct {
	ID          string
	StatusToken string
	UploadToken string // empty unless HasFile
}

// CreateSecret stores a new secret. File secrets start pending until CompleteUpload.
func (s *SQLite) CreateSecret(ctx context.Context, ns NewSecret, now time.Time) (Created, error) {
	return insertSecret(ctx, s.db, random(16), ns, now)
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func insertSecret(ctx context.Context, db execer, id string, ns NewSecret, now time.Time) (Created, error) {
	c := Created{ID: id, StatusToken: random(32)}
	state, uploadHash := "available", []byte(nil)
	if ns.HasFile {
		c.UploadToken = random(32)
		state, uploadHash = "pending", hash([]byte(c.UploadToken))
	}
	_, err := db.ExecContext(ctx, `INSERT INTO secrets
		(id, state, meta, verifier_hash, key_verifier_hash, status_hash, upload_hash, one_time, has_file, file_size, notify_email, created_at, expires_at, eph_pub)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, state, ns.Meta, hash(ns.Verifier), hash(ns.KeyVerifier), hash([]byte(c.StatusToken)), uploadHash,
		ns.OneTime, ns.HasFile, ns.FileSize, ns.NotifyEmail, ms(now), ms(ns.ExpiresAt), ns.EphPub)
	if err != nil {
		return Created{}, err
	}
	return c, nil
}

// lockUpload serialises upload calls for one secret and returns the unlock.
func (s *SQLite) lockUpload(id string) func() {
	s.uploadMu.Lock()
	l := s.uploads[id]
	if l == nil {
		l = &uploadLock{}
		s.uploads[id] = l
	}
	l.refs++
	s.uploadMu.Unlock()
	l.Lock()
	return func() { s.unlockUpload(id, l) }
}

// tryLockUpload is lockUpload that reports false instead of waiting.
func (s *SQLite) tryLockUpload(id string) (unlock func(), ok bool) {
	s.uploadMu.Lock()
	defer s.uploadMu.Unlock()
	if s.uploads[id] != nil {
		return nil, false
	}
	l := &uploadLock{refs: 1}
	l.Lock()
	s.uploads[id] = l
	return func() { s.unlockUpload(id, l) }, true
}

func (s *SQLite) unlockUpload(id string, l *uploadLock) {
	l.Unlock()
	s.uploadMu.Lock()
	defer s.uploadMu.Unlock()
	if l.refs--; l.refs == 0 {
		delete(s.uploads, id)
	}
}

type uploadState struct {
	size, written int64
	nextPart      int
}

// pendingUpload loads an upload the token may still write to.
func (s *SQLite) pendingUpload(ctx context.Context, id, token string, now time.Time) (uploadState, error) {
	var u uploadState
	var tokenHash []byte
	var created, expires int64
	err := s.db.QueryRowContext(ctx, `SELECT upload_hash, file_size, written, next_part, created_at, expires_at
		FROM secrets WHERE id = ? AND state = 'pending'`, id).
		Scan(&tokenHash, &u.size, &u.written, &u.nextPart, &created, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return u, ErrNotFound
	}
	if err != nil {
		return u, err
	}
	if subtle.ConstantTimeCompare(tokenHash, hash([]byte(token))) != 1 || uploadOver(now, created, expires) {
		return u, ErrNotFound
	}
	return u, nil
}

// uploadOver reports whether a pending upload has expired or used up its window.
func uploadOver(now time.Time, created, expires int64) bool {
	return ms(now) >= expires || ms(now) >= created+UploadWindow.Milliseconds()
}

// AppendPart appends the next sequential part (numbered from 0) of a file upload.
// A rejected or failed part leaves the upload unchanged so it can be retried.
func (s *SQLite) AppendPart(ctx context.Context, id, token string, part int, r io.Reader, now time.Time) (err error) {
	defer func() { err = hideID(id, err) }()
	defer s.lockUpload(id)()
	u, err := s.pendingUpload(ctx, id, token, now)
	if err != nil {
		return err
	}
	if part != u.nextPart {
		return ErrOutOfOrder
	}
	remaining := u.size - u.written
	// With nothing remaining, the file is left alone: an interrupted complete
	// may have moved it, and any bytes sent are rejected below.
	var dst io.Writer = io.Discard
	undo := func() error { return nil }
	if remaining > 0 {
		f, err := os.OpenFile(s.filePath(id)+".part", os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		if fi.Size() < u.written {
			return errors.New("store: bytes of earlier parts are missing")
		}
		undo = func() error { return f.Truncate(u.written) }
		if err := undo(); err != nil { // drops what a part cut short by a crash wrote
			return err
		}
		if _, err := f.Seek(u.written, io.SeekStart); err != nil {
			return err
		}
		dst = f
	}
	n, err := io.Copy(dst, io.LimitReader(r, remaining+1))
	if err == nil && n > remaining {
		err = ErrTooLarge
	}
	if err == nil {
		_, err = s.db.ExecContext(ctx, `UPDATE secrets SET written = written + ?, next_part = next_part + 1 WHERE id = ?`, n, id)
	}
	if err != nil {
		if uerr := undo(); uerr != nil {
			return errors.Join(err, uerr)
		}
		return err
	}
	return nil
}

// Completed is what a CompleteUpload changed for a request. It is zero for a
// plain secret and for a repeated complete.
type Completed struct {
	AnswerReady bool // this call made the request's answer ready
	ExpiresAt   time.Time
	NotifyEmail string // the requester's email when they asked to be told; else ""
}

// CompleteUpload makes a fully uploaded file secret available. Repeating it
// with the same token succeeds while the secret is available, so a client
// whose response was lost can retry. now is read again after every wait: the
// upload must still be in time when it ends.
func (s *SQLite) CompleteUpload(ctx context.Context, id, token string, now func() time.Time) (_ Completed, err error) {
	defer func() { err = hideID(id, err) }()
	defer s.lockUpload(id)()
	u, err := s.pendingUpload(ctx, id, token, now())
	if errors.Is(err, ErrNotFound) {
		var tokenHash []byte
		qerr := s.db.QueryRowContext(ctx, `SELECT upload_hash FROM secrets WHERE id = ? AND state = 'available' AND expires_at > ?`,
			id, ms(now())).Scan(&tokenHash)
		if qerr == nil && tokenHash != nil && subtle.ConstantTimeCompare(tokenHash, hash([]byte(token))) == 1 {
			return Completed{}, nil
		}
		if qerr != nil && !errors.Is(qerr, sql.ErrNoRows) {
			return Completed{}, qerr
		}
	}
	if err != nil {
		return Completed{}, err
	}
	if u.written != u.size {
		return Completed{}, ErrSizeMismatch
	}
	path, part := s.filePath(id), s.filePath(id)+".part"
	merr := checkSize(path, u.size)
	switch {
	case merr == nil:
		// An earlier complete was interrupted after its rename. A .part next
		// to the whole file is a leftover.
		if err := os.Remove(part); err != nil && !errors.Is(err, os.ErrNotExist) {
			return Completed{}, err
		}
	case errors.Is(merr, os.ErrNotExist), errors.Is(merr, ErrSizeMismatch):
		if u.size == 0 {
			if err := os.WriteFile(part, nil, 0o600); err != nil {
				return Completed{}, err
			}
		}
		err := checkSize(part, u.size)
		if errors.Is(err, os.ErrNotExist) {
			return Completed{}, merr
		}
		if err != nil {
			return Completed{}, err
		}
		if err := os.Rename(part, path); err != nil {
			return Completed{}, err
		}
	default:
		return Completed{}, merr
	}
	// On failure the upload stays pending, and a retry finds the moved file.
	if err := s.syncDir(s.files); err != nil {
		return Completed{}, err
	}
	return s.markAvailable(ctx, id, now)
}

// markAvailable ends id's upload. If it is a request's answer, the requester's
// email is handed over in the same transaction.
func (s *SQLite) markAvailable(ctx context.Context, id string, now func() time.Time) (Completed, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Completed{}, err
	}
	defer tx.Rollback()
	var answer bool
	var created, expires int64
	var email string
	// upload_hash stays so a repeated complete succeeds; burn and expiry clear it.
	err = tx.QueryRowContext(ctx, `UPDATE secrets SET state = 'available' WHERE id = ? AND state = 'pending'
		RETURNING eph_pub IS NOT NULL, created_at, expires_at, COALESCE((SELECT r.notify_email FROM requests r WHERE r.id = secrets.id), '')`, id).
		Scan(&answer, &created, &expires, &email)
	if errors.Is(err, sql.ErrNoRows) {
		return Completed{}, ErrNotFound // burned or expired meanwhile; its queued cleanup deletes the file
	}
	if err != nil {
		return Completed{}, err
	}
	// Only now is there nothing left to wait for: the update took the write lock.
	if uploadOver(now(), created, expires) {
		return Completed{}, ErrNotFound // rolled back to pending; the sweep deletes the file
	}
	var c Completed
	if answer {
		c = Completed{AnswerReady: true, ExpiresAt: time.UnixMilli(expires), NotifyEmail: email}
		if err := clearAnswerNotify(ctx, tx, id, email); err != nil {
			return Completed{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return Completed{}, err
	}
	return c, nil
}

// checkSize returns ErrSizeMismatch unless path is a regular file of size bytes.
func checkSize(path string, size int64) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || fi.Size() != size {
		return ErrSizeMismatch
	}
	return nil
}

type Opened struct {
	Meta          []byte
	OneTime       bool
	HasFile       bool
	FileSize      int64
	DownloadToken string // set when HasFile; valid for DownloadTTL
	EphPub        []byte // set for a request's answer
	ExpiresAt     time.Time
	NotifyEmail   string // the creator's email on the first open when they asked to be told; else ""
}

// OpenSecret returns a secret's meta to a holder of its verifiers. One-time
// secrets are consumed atomically. A wrong key verifier changes nothing; a
// right key with a wrong verifier (a wrong password) is counted, and the
// MaxFailedAttempts-th one burns the secret (ErrBurnedAttempts, returned
// with OneTime, HasFile, and ExpiresAt set).
func (s *SQLite) OpenSecret(ctx context.Context, id string, keyVerifier, verifier []byte, now time.Time) (Opened, error) {
	return s.openSecret(ctx, id, keyVerifier, verifier, now, false)
}

// openSecret opens a plain secret, or a request's answer when answer is set.
func (s *SQLite) openSecret(ctx context.Context, id string, keyVerifier, verifier []byte, now time.Time, answer bool) (Opened, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Opened{}, err
	}
	defer tx.Rollback()
	var o Opened
	var verifierHash, keyVerifierHash []byte
	var expires int64
	var failed int
	var notify string
	err = tx.QueryRowContext(ctx, `SELECT meta, verifier_hash, key_verifier_hash, failed_attempts, one_time, has_file, file_size, expires_at, eph_pub, notify_email
		FROM secrets WHERE id = ? AND state = 'available' AND (eph_pub IS NOT NULL) = ?`, id, answer).
		Scan(&o.Meta, &verifierHash, &keyVerifierHash, &failed, &o.OneTime, &o.HasFile, &o.FileSize, &expires, &o.EphPub, &notify)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && ms(now) >= expires) {
		return Opened{}, ErrNotFound
	}
	if err != nil {
		return Opened{}, err
	}
	if subtle.ConstantTimeCompare(keyVerifierHash, hash(keyVerifier)) != 1 {
		return Opened{}, ErrWrongKey
	}
	o.ExpiresAt = time.UnixMilli(expires)
	if subtle.ConstantTimeCompare(verifierHash, hash(verifier)) != 1 {
		// Without a password (meta flags bit 0, SPEC D1) the verifier follows
		// from the key alone, so a mismatch is a bad key: not counted (R6.2).
		if len(o.Meta) < 2 || o.Meta[1]&1 == 0 {
			return Opened{}, ErrWrongKey
		}
		burn := failed+1 >= MaxFailedAttempts
		err := s.failAttempt(ctx, tx, id, burn, now)
		switch {
		case errors.Is(err, errCommitted):
			// Burned, but deleting its files failed.
			return Opened{OneTime: o.OneTime, HasFile: o.HasFile, ExpiresAt: o.ExpiresAt}, fmt.Errorf("%w: %w", ErrBurnedAttempts, err)
		case err != nil:
			return Opened{}, err
		case burn:
			return Opened{OneTime: o.OneTime, HasFile: o.HasFile, ExpiresAt: o.ExpiresAt}, ErrBurnedAttempts
		}
		return Opened{}, ErrWrongPassword
	}
	// The notify email is handed over once, on the first open, and then forgotten.
	o.NotifyEmail = notify
	if o.OneTime {
		_, err = tx.ExecContext(ctx, `UPDATE secrets SET state = 'opened', meta = NULL, opened_at = ?, open_count = 1, notify_email = '' WHERE id = ?`, ms(now), id)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE secrets SET open_count = open_count + 1, opened_at = COALESCE(opened_at, ?), notify_email = '' WHERE id = ?`, ms(now), id)
	}
	if err != nil {
		return Opened{}, err
	}
	if o.HasFile {
		o.DownloadToken = random(32)
		if _, err := tx.ExecContext(ctx, `INSERT INTO downloads (token_hash, secret_id, expires_at) VALUES (?, ?, ?)`,
			hash([]byte(o.DownloadToken)), id, ms(now.Add(DownloadTTL))); err != nil {
			return Opened{}, err
		}
		if o.OneTime {
			if err := scheduleCleanup(ctx, tx, id, now.Add(DownloadTTL)); err != nil {
				return Opened{}, err
			}
		}
	}
	return o, tx.Commit()
}

// failAttempt records a wrong password inside tx and commits it, burning the
// secret when burn is set.
func (s *SQLite) failAttempt(ctx context.Context, tx *sql.Tx, id string, burn bool, now time.Time) error {
	q := `UPDATE secrets SET failed_attempts = failed_attempts + 1 WHERE id = ?`
	if burn {
		q = `UPDATE secrets SET failed_attempts = failed_attempts + 1, state = 'burned', burn_reason = 'attempts', meta = NULL, notify_email = '' WHERE id = ?`
	}
	if _, err := tx.ExecContext(ctx, q, id); err != nil {
		return err
	}
	if burn {
		if err := endDownloads(ctx, tx, id, now); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if burn {
		if err := s.removeNow(ctx, id); err != nil {
			return fmt.Errorf("%w: %w", errCommitted, err)
		}
	}
	return nil
}

// errCommitted marks a failure after failAttempt's burn was committed.
var errCommitted = errors.New("burn committed")

// ReadFile copies a secret's encrypted file to w. For one-time secrets the file
// and its tokens are deleted after a complete copy; a failed copy keeps both.
// ErrFileCleanup means the copy succeeded and only deleting the file failed.
// The token must be valid at the start; now is read again after the copy, as
// the file is due for deletion from then, or from the token's end if earlier.
func (s *SQLite) ReadFile(ctx context.Context, id, token string, w io.Writer, now func() time.Time) (err error) {
	defer func() { err = hideID(id, err) }()
	var oneTime bool
	var tokenEnds int64
	err = s.db.QueryRowContext(ctx, `SELECT s.one_time, d.expires_at FROM downloads d JOIN secrets s ON s.id = d.secret_id
		WHERE d.token_hash = ? AND d.secret_id = ? AND d.expires_at > ? AND s.state IN ('available', 'opened')`,
		hash([]byte(token)), id, ms(now())).Scan(&oneTime, &tokenEnds)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	f, err := os.Open(s.filePath(id))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := io.Copy(w, f); err != nil {
		return err
	}
	if !oneTime {
		return nil
	}
	due := time.UnixMilli(min(ms(now()), tokenEnds))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := endDownloads(ctx, tx, id, due); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if err := s.removeNow(ctx, id); err != nil {
		return fmt.Errorf("%w: %w", ErrFileCleanup, err)
	}
	return nil
}

type Status struct {
	State     string // pending, available, opened, burned, expired
	CreatedAt time.Time
	ExpiresAt time.Time
	OpenedAt  *time.Time
	OpenCount int
	OneTime   bool
	HasFile   bool

	FailedAttempts int    // wrong passwords so far
	BurnReason     string // "creator" or "attempts" once burned, else ""
}

func (s *SQLite) Status(ctx context.Context, id, statusToken string, now time.Time) (Status, error) {
	var st Status
	var tokenHash []byte
	var created, expires int64
	var opened sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT status_hash, state, created_at, expires_at, opened_at, open_count, one_time, has_file,
		failed_attempts, burn_reason
		FROM secrets WHERE id = ?`, id).
		Scan(&tokenHash, &st.State, &created, &expires, &opened, &st.OpenCount, &st.OneTime, &st.HasFile,
			&st.FailedAttempts, &st.BurnReason)
	if errors.Is(err, sql.ErrNoRows) {
		return Status{}, ErrNotFound
	}
	if err != nil {
		return Status{}, err
	}
	if subtle.ConstantTimeCompare(tokenHash, hash([]byte(statusToken))) != 1 {
		return Status{}, ErrNotFound
	}
	st.CreatedAt, st.ExpiresAt = time.UnixMilli(created), time.UnixMilli(expires)
	if opened.Valid {
		t := time.UnixMilli(opened.Int64)
		st.OpenedAt = &t
	}
	if (st.State == "pending" || st.State == "available") && ms(now) >= expires ||
		st.State == "pending" && ms(now) >= created+UploadWindow.Milliseconds() {
		st.State = "expired"
	}
	return st, nil
}

// Burn destroys a pending or available secret and reports whether it did;
// terminal secrets are left as is. st is the status before the burn.
func (s *SQLite) Burn(ctx context.Context, id, statusToken string, now time.Time) (st Status, burned bool, err error) {
	if st, err = s.Status(ctx, id, statusToken, now); err != nil {
		return Status{}, false, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return st, false, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE secrets SET state = 'burned', burn_reason = 'creator', meta = NULL, upload_hash = NULL, notify_email = ''
		WHERE id = ? AND (state = 'available' OR state = 'pending' AND created_at > ?) AND expires_at > ?`,
		id, ms(now.Add(-UploadWindow)), ms(now))
	if err != nil {
		return st, false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return st, false, nil
	}
	if err := endDownloads(ctx, tx, id, now); err != nil {
		return st, false, err
	}
	if err := tx.Commit(); err != nil {
		return st, false, err
	}
	return st, true, s.removeNow(ctx, id)
}

// Expired is a secret or request that Sweep expired.
type Expired struct {
	ID        string
	Request   bool // a request (answered or not), not a secret
	OneTime   bool // secrets only
	HasFile   bool
	ExpiresAt time.Time
}

// dueSecrets selects the secrets expired at ?1, then the unexpired uploads
// started at or before ?2. The halves are disjoint, and each state condition
// must match its partial index (migration 006) for SQLite to use it.
const dueSecrets = `SELECT id, eph_pub IS NOT NULL, one_time, has_file, expires_at FROM secrets
	WHERE state IN ('available', 'pending') AND expires_at <= ?1
	UNION ALL
	SELECT id, eph_pub IS NOT NULL, one_time, has_file, expires_at FROM secrets
	WHERE state = 'pending' AND created_at <= ?2 AND expires_at > ?1`

// dueSince selects when secret ?1 ended, if it has at ?2: at its expiry, or for
// a pending upload after ?3 ms if that is earlier.
const dueSince = `SELECT iif(state = 'pending', MIN(expires_at, created_at + ?3), expires_at) AS due
	FROM secrets WHERE id = ?1 AND state IN ('pending', 'available') AND due <= ?2`

const dropExpiredDownloads = `DELETE FROM downloads WHERE expires_at <= ?`

// Sweep expires due secrets, stalled uploads, and requests (returning them;
// a request's answer is reported as the request, and an abandoned answer
// upload not at all), deletes files no longer downloadable (up to a limit;
// CleanUp does the rest), drops old tombstones and expired sessions, and truncates the WAL so consumed
// ciphertext does not linger on disk.
func (s *SQLite) Sweep(ctx context.Context, now time.Time) ([]Expired, error) {
	// Requests first: expiring their answers below would hide whether they had a file.
	rows, err := s.db.QueryContext(ctx, `SELECT r.id, r.expires_at, COALESCE(a.state = 'available' AND a.has_file, 0)
		FROM requests r LEFT JOIN secrets a ON a.id = r.id AND a.eph_pub IS NOT NULL
		WHERE r.state = 'open' AND r.expires_at <= ? AND COALESCE(a.state, '') NOT IN ('opened', 'burned')`, ms(now))
	if err != nil {
		return nil, err
	}
	var requests []Expired
	for rows.Next() {
		e := Expired{Request: true}
		var exp int64
		if err := rows.Scan(&e.ID, &exp, &e.HasFile); err != nil {
			rows.Close()
			return nil, err
		}
		e.ExpiresAt = time.UnixMilli(exp)
		requests = append(requests, e)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	rows, err = s.db.QueryContext(ctx, dueSecrets, ms(now), ms(now.Add(-UploadWindow)))
	if err != nil {
		return nil, err
	}
	var secrets []dueSecret
	for rows.Next() {
		var d dueSecret
		var exp int64
		if err := rows.Scan(&d.ID, &d.answer, &d.OneTime, &d.HasFile, &exp); err != nil {
			rows.Close()
			return nil, err
		}
		d.ExpiresAt = time.UnixMilli(exp)
		secrets = append(secrets, d)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// From here on, expired holds what has changed, and is returned even with an error.
	var expired []Expired
	// A file that can't be removed doesn't stop the sweep: its error is
	// collected and returned at the end, after everything else has run.
	var fileErrs []error
	fail := func(err error) ([]Expired, error) { return expired, errors.Join(joinFileErrors(fileErrs), err) }
	for batch := range slices.Chunk(secrets, cleanupBatch) {
		ended, err := s.expireSecrets(ctx, batch, now)
		if err != nil {
			return fail(err)
		}
		for _, d := range ended {
			if !d.answer {
				expired = append(expired, d.Expired)
			}
		}
	}

	if _, err := s.db.ExecContext(ctx, dropExpiredDownloads, ms(now)); err != nil {
		return fail(err)
	}
	errs, err := s.cleanUpDue(ctx, now, s.maxCleanups)
	fileErrs = append(fileErrs, errs...)
	if err != nil {
		return fail(err)
	}

	if _, err := s.db.ExecContext(ctx, `DELETE FROM secrets WHERE expires_at <= ?`, ms(now.Add(-TombstoneTTL))); err != nil {
		return fail(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE requests SET state = 'expired', label = NULL, notify_email = '' WHERE state = 'open' AND expires_at <= ?`, ms(now)); err != nil {
		return fail(err)
	}
	expired = append(expired, requests...)
	if _, err := s.db.ExecContext(ctx, `DELETE FROM requests WHERE expires_at <= ?`, ms(now.Add(-TombstoneTTL))); err != nil {
		return fail(err)
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, ms(now)); err != nil {
		return fail(err)
	}
	if _, err := s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return fail(err)
	}
	return expired, joinFileErrors(fileErrs)
}

// dueSecret is a row of dueSecrets.
type dueSecret struct {
	Expired
	answer bool // a request's answer
}

// expireSecrets expires a batch of due secrets in one transaction and returns
// those it changed. It checks each again: since the select, a secret may have
// been opened or burned, or a request's stalled answer replaced.
func (s *SQLite) expireSecrets(ctx context.Context, batch []dueSecret, now time.Time) ([]dueSecret, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var ended []dueSecret
	for _, d := range batch {
		// Queued by when it ended, at its expiry or at the end of its upload
		// window, it goes before cleanups that keep failing.
		var due int64
		err := tx.QueryRowContext(ctx, dueSince, d.ID, ms(now), UploadWindow.Milliseconds()).Scan(&due)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE secrets SET state = 'expired', meta = NULL, upload_hash = NULL, notify_email = ''
			WHERE id = ?`, d.ID); err != nil {
			return nil, err
		}
		if err := endDownloads(ctx, tx, d.ID, time.UnixMilli(due)); err != nil {
			return nil, err
		}
		ended = append(ended, d)
	}
	return ended, tx.Commit()
}

func collect(rows *sql.Rows) ([]string, error) {
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
