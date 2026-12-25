package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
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
	err := db.QueryRowContext(ctx, `SELECT r.state, r.label, r.proof_hash, r.manage_hash, r.created_at, r.expires_at,
		s.state, s.created_at, s.opened_at, s.has_file, s.eph_pub
		FROM requests r LEFT JOIN secrets s ON s.id = r.id AND s.eph_pub IS NOT NULL WHERE r.id = ?`, id).
		Scan(&stored, &r.Label, &r.proofHash, &r.manageHash, &created, &expires,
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

// Respond stores the answer to an open request and returns its upload token
// (empty unless it has a file) and expiry. ns.EphPub must be set; the answer is one-time
// and expires with the request. An answer whose file upload is pending or was
// abandoned is replaced, so a failed upload doesn't use up the request.
func (s *SQLite) Respond(ctx context.Context, id string, proof []byte, ns NewSecret, now time.Time) (string, time.Time, error) {
	defer s.lockUpload(id)()
	// The old answer goes first, in its own transaction, so that no answer
	// ever refers to files already deleted. The lock keeps others off id.
	if err := s.dropAnswer(ctx, id, proof, now); err != nil {
		return "", time.Time{}, err
	}
	if err := s.removeFiles(id); err != nil {
		return "", time.Time{}, err
	}
	if err := s.syncDir(s.files); err != nil {
		return "", time.Time{}, err // the cleanup stays queued; a retry syncs again
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", time.Time{}, err
	}
	defer tx.Rollback()
	r, err := openRequest(ctx, tx, id, proof, now) // it may have expired meanwhile
	if err != nil {
		return "", time.Time{}, err
	}
	ns.OneTime, ns.ExpiresAt = true, r.ExpiresAt
	c, err := insertSecret(ctx, tx, id, ns, now)
	if err != nil {
		return "", time.Time{}, err
	}
	// The old answer's cleanup is done, and must not reach the new one's files.
	if _, err := tx.ExecContext(ctx, `DELETE FROM file_cleanups WHERE id = ?`, id); err != nil {
		return "", time.Time{}, err
	}
	return c.UploadToken, r.ExpiresAt, tx.Commit()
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
// and queues the cleanup of its files.
func (s *SQLite) dropAnswer(ctx context.Context, id string, proof []byte, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := openRequest(ctx, tx, id, proof, now); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM secrets WHERE id = ? AND eph_pub IS NOT NULL`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		if err := scheduleCleanup(ctx, tx, id, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// TakeAnswerNotify returns the requester's notify email once the request's
// answer is available, and clears it, so it is handed over at most once.
// It returns "" for anything else, including a plain secret's id.
func (s *SQLite) TakeAnswerNotify(ctx context.Context, id string) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var email string
	err = tx.QueryRowContext(ctx, `SELECT r.notify_email FROM requests r JOIN secrets a ON a.id = r.id AND a.eph_pub IS NOT NULL
		WHERE r.id = ? AND a.state = 'available'`, id).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && email == "") {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE requests SET notify_email = '' WHERE id = ?`, id); err != nil {
		return "", err
	}
	return email, tx.Commit()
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
	if _, err := tx.ExecContext(ctx, `UPDATE secrets SET state = 'burned', burn_reason = 'creator', meta = NULL, upload_hash = NULL
		WHERE id = ? AND eph_pub IS NOT NULL AND state IN ('pending', 'available')`, id); err != nil {
		return r, false, err
	}
	if err := endDownloads(ctx, tx, id, now); err != nil {
		return r, false, err
	}
	if err := tx.Commit(); err != nil {
		return r, false, err
	}
	return r, true, s.removeLocked(ctx, id)
}
