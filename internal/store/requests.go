package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"os"
	"time"
)

// A secret request's answer is a one-time secret stored under the request's
// id, so it uses the secret file upload and download as they are. Its eph_pub
// keeps it from being opened as a plain secret.

type NewRequest struct {
	Label     []byte // sealed label; nil when there is none
	Proof     []byte // respond proof; its hash is stored
	ExpiresAt time.Time

	NotifyEmail string // the requester's login email when they asked to be told about the answer
}

type CreatedRequest struct {
	ID          string
	ManageToken string
}

func (s *SQLite) CreateRequest(ctx context.Context, nr NewRequest, now time.Time) (CreatedRequest, error) {
	c := CreatedRequest{ID: random(16), ManageToken: random(32)}
	_, err := s.db.ExecContext(ctx, `INSERT INTO requests (id, state, label, proof_hash, manage_hash, created_at, expires_at, notify_email)
		VALUES (?, 'open', ?, ?, ?, ?, ?, ?)`,
		c.ID, nr.Label, hash(nr.Proof), hash([]byte(c.ManageToken)), ms(now), ms(nr.ExpiresAt), nr.NotifyEmail)
	if err != nil {
		return CreatedRequest{}, err
	}
	return c, nil
}

// Request is a request's state. Label is nil once burned or expired; the
// answer fields are set once answered.
type Request struct {
	State      string // open, answered, opened, burned, expired
	Label      []byte
	CreatedAt  time.Time
	ExpiresAt  time.Time
	AnsweredAt *time.Time
	OpenedAt   *time.Time
	HasFile    bool
	EphPub     []byte

	proofHash, manageHash []byte
	notifyEmail           string // cleared once the answer is ready
}

type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func loadRequest(ctx context.Context, db queryer, id string, now time.Time) (Request, error) {
	var r Request
	var stored string
	var created, expires int64
	var answerState sql.NullString
	var answered, opened sql.NullInt64
	var hasFile sql.NullBool
	var ephPub []byte
	err := db.QueryRowContext(ctx, `SELECT r.state, r.label, r.proof_hash, r.manage_hash, r.created_at, r.expires_at, r.notify_email,
		s.state, s.created_at, s.opened_at, s.has_file, s.eph_pub
		FROM requests r LEFT JOIN secrets s ON s.id = r.id AND s.eph_pub IS NOT NULL WHERE r.id = ?`, id).
		Scan(&stored, &r.Label, &r.proofHash, &r.manageHash, &created, &expires, &r.notifyEmail,
			&answerState, &answered, &opened, &hasFile, &ephPub)
	if errors.Is(err, sql.ErrNoRows) {
		return Request{}, ErrNotFound
	}
	if err != nil {
		return Request{}, err
	}
	r.CreatedAt, r.ExpiresAt = time.UnixMilli(created), time.UnixMilli(expires)
	switch {
	case stored == "burned":
		r.State = "burned"
	case answerState.String == "opened":
		r.State = "opened"
	case stored == "expired" || ms(now) >= expires:
		r.State = "expired"
	case answerState.String == "available":
		r.State = "answered"
	case answerState.String == "burned": // too many wrong passwords
		r.State = "burned"
	default: // unanswered, or the answer's file upload is pending or was abandoned
		r.State = "open"
	}
	switch r.State {
	case "answered", "opened":
		t := time.UnixMilli(answered.Int64)
		r.AnsweredAt, r.HasFile, r.EphPub = &t, hasFile.Bool, ephPub
		if opened.Valid {
			t := time.UnixMilli(opened.Int64)
			r.OpenedAt = &t
		}
	case "burned", "expired":
		r.Label = nil
	}
	return r, nil
}

// RequestInfo is the responder's view: ErrNotFound once burned or expired.
func (s *SQLite) RequestInfo(ctx context.Context, id string, now time.Time) (Request, error) {
	r, err := loadRequest(ctx, s.db, id, now)
	if err == nil && (r.State == "burned" || r.State == "expired") {
		return Request{}, ErrNotFound
	}
	return r, err
}

// RequestStatus is the requester's view; a wrong manage token is ErrNotFound.
func (s *SQLite) RequestStatus(ctx context.Context, id, manageToken string, now time.Time) (Request, error) {
	return requestWithToken(ctx, s.db, id, manageToken, now)
}

func requestWithToken(ctx context.Context, db queryer, id, manageToken string, now time.Time) (Request, error) {
	r, err := loadRequest(ctx, db, id, now)
	if err != nil {
		return Request{}, err
	}
	if subtle.ConstantTimeCompare(r.manageHash, hash([]byte(manageToken))) != 1 {
		return Request{}, ErrNotFound
	}
	return r, nil
}

// Answered is an accepted answer. Without a file it is ready at once.
type Answered struct {
	UploadToken string // empty unless the answer has a file
	ExpiresAt   time.Time
	NotifyEmail string // the requester's email when the answer is ready and they asked to be told; else ""
}

// Respond stores the answer to an open request. ns.EphPub must be set; the
// answer is one-time and expires with the request. An answer whose file upload
// is pending or was abandoned is replaced, so a failed upload doesn't use up
// the request. now is read again after every wait: the request must still be
// open when the answer is stored.
func (s *SQLite) Respond(ctx context.Context, id string, proof []byte, ns NewSecret, now func() time.Time) (Answered, error) {
	defer s.lockUpload(id)()
	// The old answer goes first, in its own transaction, so that no answer
	// ever refers to files already deleted. The lock keeps others off id.
	fresh, err := s.dropAnswer(ctx, id, proof, now)
	if err != nil {
		return Answered{}, err
	}
	if !fresh || ns.HasFile {
		if err := s.removeFiles(id); err != nil {
			return Answered{}, err
		}
		if err := s.syncDir(s.files); err != nil {
			return Answered{}, err // the cleanup stays queued; a retry syncs again
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Answered{}, err
	}
	defer tx.Rollback()
	// The old answer's cleanup is done, and must not reach the new one's files.
	// This write also takes the database's write lock, the last thing to wait for.
	if _, err := tx.ExecContext(ctx, `DELETE FROM file_cleanups WHERE id = ?`, id); err != nil {
		return Answered{}, err
	}
	t := now()
	r, err := openRequest(ctx, tx, id, proof, t) // it may have expired meanwhile
	if err != nil {
		return Answered{}, err
	}
	ns.OneTime, ns.ExpiresAt = true, r.ExpiresAt
	c, err := insertSecret(ctx, tx, id, ns, t)
	if err != nil {
		return Answered{}, err
	}
	a := Answered{UploadToken: c.UploadToken, ExpiresAt: r.ExpiresAt}
	if !ns.HasFile {
		a.NotifyEmail = r.notifyEmail
		if err := clearAnswerNotify(ctx, tx, id, a.NotifyEmail); err != nil {
			return Answered{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return Answered{}, err
	}
	return a, nil
}

// clearAnswerNotify forgets the requester's email (if any) in the transaction
// that makes the answer ready, so that it is handed over at most once.
func clearAnswerNotify(ctx context.Context, tx *sql.Tx, id, email string) error {
	if email == "" {
		return nil
	}
	_, err := tx.ExecContext(ctx, `UPDATE requests SET notify_email = '' WHERE id = ?`, id)
	return err
}

// openRequest loads a request that proof may still answer.
func openRequest(ctx context.Context, db queryer, id string, proof []byte, now time.Time) (Request, error) {
	r, err := loadRequest(ctx, db, id, now)
	if err != nil {
		return Request{}, err
	}
	if subtle.ConstantTimeCompare(r.proofHash, hash(proof)) != 1 {
		return Request{}, ErrNotFound
	}
	switch r.State {
	case "answered", "opened":
		return Request{}, ErrAnswered
	case "burned", "expired":
		return Request{}, ErrNotFound
	}
	return r, nil
}

// dropAnswer deletes an open request's pending or abandoned answer, if any,
// and queues the cleanup of its files. fresh means there was nothing to clean
// up: no answer, no files, and no queued cleanup whose deletions may be unsynced.
func (s *SQLite) dropAnswer(ctx context.Context, id string, proof []byte, now func() time.Time) (fresh bool, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	t := now()
	if _, err := openRequest(ctx, tx, id, proof, t); err != nil {
		return false, err
	}
	// A stalled upload's files were due at the end of its window, not only now.
	// The request is open, so its expiry can't have come first.
	due := ms(t)
	err = tx.QueryRowContext(ctx, `DELETE FROM secrets WHERE id = ?1 AND eph_pub IS NOT NULL
		RETURNING iif(state = 'pending', MIN(created_at + ?2, ?3), ?3)`, id, UploadWindow.Milliseconds(), due).Scan(&due)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if err != nil && s.noFiles(id) {
		var queued bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM file_cleanups WHERE id = ?)`, id).Scan(&queued); err != nil {
			return false, err
		}
		return !queued, nil // nothing changed, so nothing to commit
	}
	if err := scheduleCleanup(ctx, tx, id, time.UnixMilli(due)); err != nil {
		return false, err
	}
	return false, tx.Commit()
}

// noFiles reports whether id certainly has neither a stored nor a partial file.
func (s *SQLite) noFiles(id string) bool {
	for _, p := range []string{s.filePath(id), s.filePath(id) + ".part"} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

// OpenRequest opens a request's answer for the holder of its manage token,
// like OpenSecret. Burn and expiry reach the answer too, so its own state decides.
func (s *SQLite) OpenRequest(ctx context.Context, id, manageToken string, keyVerifier, verifier []byte, now time.Time) (Opened, error) {
	if _, err := requestWithToken(ctx, s.db, id, manageToken, now); err != nil {
		return Opened{}, err
	}
	return s.openSecret(ctx, id, keyVerifier, verifier, now, true)
}

// BurnRequest destroys an open or answered request and its answer, and
// reports whether it did. Opened, expired, and burned requests are left as
// they are. r is the request before the burn.
func (s *SQLite) BurnRequest(ctx context.Context, id, manageToken string, now time.Time) (r Request, burned bool, err error) {
	defer s.lockUpload(id)()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Request{}, false, err
	}
	defer tx.Rollback()
	r, err = requestWithToken(ctx, tx, id, manageToken, now)
	if err != nil {
		return Request{}, false, err
	}
	if r.State != "open" && r.State != "answered" {
		return r, false, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE requests SET state = 'burned', label = NULL, notify_email = '' WHERE id = ?`, id); err != nil {
		return r, false, err
	}
	// A stalled upload's files were due at the end of its window, not only now.
	due := ms(now)
	err = tx.QueryRowContext(ctx, dueSince, id, due, UploadWindow.Milliseconds()).Scan(&due)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return r, false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE secrets SET state = 'burned', burn_reason = 'creator', meta = NULL, upload_hash = NULL
		WHERE id = ? AND eph_pub IS NOT NULL AND state IN ('pending', 'available')`, id); err != nil {
		return r, false, err
	}
	if err := endDownloads(ctx, tx, id, time.UnixMilli(due)); err != nil {
		return r, false, err
	}
	if err := tx.Commit(); err != nil {
		return r, false, err
	}
	return r, true, s.removeLocked(ctx, id)
}
