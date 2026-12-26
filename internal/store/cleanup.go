package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"time"
)

// File deletion is durable: the transaction that ends a file's use also adds
// a file_cleanups row, which is dropped only once the files are gone and the
// directory is synced. Burns and downloads delete right after that commit;
// Sweep handles expiry and retries what failed or was cut short.
//
// Lock order: take an upload lock before using the database, never while
// holding a transaction or open rows (there is one connection).

const (
	cleanupBatch = 100    // secrets per transaction and per set of held upload locks
	maxCleanups  = 10_000 // cleanups tried by one Sweep, new and queued, or one CleanUp
	// Wait after a failed try, so other cleanups go first. Shorter than the
	// minute between sweeps, so the next one retries even if it is a bit early.
	cleanupRetry  = 50 * time.Second
	maxFileErrors = 10 // file errors a sweep reports in full
)

const dueCleanups = `SELECT id FROM file_cleanups WHERE due_at <= ? ORDER BY due_at LIMIT ?`

const oldestCleanup = `SELECT MIN(eligible_at) FROM file_cleanups`

// scheduleCleanup makes id's files due for deletion at the given time.
// Scheduled again, a cleanup stays eligible since the earlier time.
func scheduleCleanup(ctx context.Context, tx *sql.Tx, id string, at time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO file_cleanups (id, due_at, eligible_at) VALUES (?1, ?2, ?2)
		ON CONFLICT (id) DO UPDATE SET due_at = excluded.due_at, eligible_at = MIN(eligible_at, excluded.eligible_at)`, id, ms(at))
	return err
}

// endDownloads drops id's download tokens and makes its files due for deletion at due.
func endDownloads(ctx context.Context, tx *sql.Tx, id string, due time.Time) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM downloads WHERE secret_id = ?`, id); err != nil {
		return err
	}
	return scheduleCleanup(ctx, tx, id, due)
}

// removeNow deletes the files of a secret whose burn or download has just been
// committed. Such a secret is never replaced, so an upload call holding the
// lock doesn't prevent it; the cleanup then stays queued, because that call
// may still create a file.
func (s *SQLite) removeNow(ctx context.Context, id string) error {
	unlock, ok := s.tryLockUpload(id)
	if !ok {
		return s.removeFiles(id)
	}
	defer unlock()
	return s.removeLocked(ctx, id)
}

// removeLocked is removeNow for a caller holding id's upload lock.
func (s *SQLite) removeLocked(ctx context.Context, id string) error {
	if err := s.removeFiles(id); err != nil {
		return err
	}
	if err := s.syncDir(s.files); err != nil {
		return err
	}
	// The files are gone, so the caller succeeded: if this fails, the next
	// sweep finds nothing to delete and drops the row.
	_, _ = s.db.ExecContext(ctx, `DELETE FROM file_cleanups WHERE id = ?`, id)
	return nil
}

// syncDir makes renames and deletions in a directory survive a power loss,
// where the system can.
func syncDir(path string) error {
	if runtime.GOOS == "windows" {
		return nil // has no directory sync
	}
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return ignoreUnsupported(d.Sync())
}

// ignoreUnsupported drops the errors of filesystems that can't sync a
// directory (EINVAL on Linux); retrying would never help.
func ignoreUnsupported(err error) error {
	if errors.Is(err, syscall.EINVAL) || errors.Is(err, errors.ErrUnsupported) {
		return nil
	}
	return err
}

// cleanUp deletes the files of those ids (at most cleanupBatch) whose cleanup
// is due, and postpones the ones that fail or have an upload call running.
// It checks each id again under its lock: a request's answer may have been
// replaced since the caller selected it. fileErrs are failed deletions.
func (s *SQLite) cleanUp(ctx context.Context, ids []string, now time.Time) (fileErrs []error, err error) {
	var done, retry []string
	for _, id := range ids {
		unlock, ok := s.tryLockUpload(id)
		if !ok {
			retry = append(retry, id)
			continue
		}
		defer unlock() // after the rows are updated below
		var unused bool
		err := s.db.QueryRowContext(ctx, `SELECT
			NOT EXISTS (SELECT 1 FROM secrets WHERE id = c.id AND state IN ('pending', 'available'))
			AND NOT EXISTS (SELECT 1 FROM downloads d JOIN secrets s ON s.id = d.secret_id
				WHERE d.secret_id = c.id AND d.expires_at > ?2 AND s.state = 'opened')
			FROM file_cleanups c WHERE c.id = ?1 AND c.due_at <= ?2`, id, ms(now)).Scan(&unused)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			continue // done or rescheduled since
		case err != nil:
			return fileErrs, err
		case !unused:
			retry = append(retry, id)
			continue
		}
		if err := s.removeFiles(id); err != nil {
			fileErrs = append(fileErrs, err)
			retry = append(retry, id)
			continue
		}
		done = append(done, id)
	}
	if len(done) > 0 {
		// Unsynced deletions may be undone by a power loss, so repeat them.
		if err := s.syncDir(s.files); err != nil {
			fileErrs = append(fileErrs, err)
			done, retry = nil, append(retry, done...)
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fileErrs, err
	}
	defer tx.Rollback()
	for _, id := range done {
		if _, err := tx.ExecContext(ctx, `DELETE FROM file_cleanups WHERE id = ?`, id); err != nil {
			return fileErrs, err
		}
	}
	for _, id := range retry {
		if _, err := tx.ExecContext(ctx, `UPDATE file_cleanups SET due_at = ? WHERE id = ? AND due_at <= ?`,
			ms(now.Add(cleanupRetry)), id, ms(now)); err != nil {
			return fileErrs, err
		}
	}
	return fileErrs, tx.Commit()
}

// cleanUpDue runs up to limit queued cleanups, oldest first. Each is tried at
// most once, as a failed one is no longer due.
func (s *SQLite) cleanUpDue(ctx context.Context, now time.Time, limit int) (fileErrs []error, err error) {
	for ; limit > 0; limit -= cleanupBatch {
		rows, err := s.db.QueryContext(ctx, dueCleanups, ms(now), min(limit, cleanupBatch))
		if err != nil {
			return fileErrs, err
		}
		ids, err := collect(rows)
		if err != nil || len(ids) == 0 {
			return fileErrs, err
		}
		errs, err := s.cleanUp(ctx, ids, now)
		fileErrs = append(fileErrs, errs...)
		if err != nil {
			return fileErrs, err
		}
	}
	return fileErrs, nil
}

// CleanUp continues the file deletions a Sweep at now left over, as many as
// one Sweep would do, and reports whether more are due. Failed ones are not
// due again at now, so calling it until more is false ends. err may be file
// errors with more still true; any other error ends the run.
func (s *SQLite) CleanUp(ctx context.Context, now time.Time) (more bool, err error) {
	fileErrs, err := s.cleanUpDue(ctx, now, s.maxCleanups)
	if err == nil {
		err = s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM file_cleanups WHERE due_at <= ?)`, ms(now)).Scan(&more)
	}
	return more, errors.Join(joinFileErrors(fileErrs), err)
}

// OldestCleanup returns how long ago the files waiting longest should first
// have been deleted, however often that has been tried; 0 if none are overdue.
// It reads one index entry, but waits for the database's one connection, so
// ctx should have a deadline.
func (s *SQLite) OldestCleanup(ctx context.Context, now time.Time) (time.Duration, error) {
	var eligible sql.NullInt64
	if err := s.db.QueryRowContext(ctx, oldestCleanup).Scan(&eligible); err != nil || !eligible.Valid {
		return 0, err
	}
	return max(now.Sub(time.UnixMilli(eligible.Int64)), 0), nil
}

// joinFileErrors joins a sweep's file errors, counting those past maxFileErrors.
func joinFileErrors(errs []error) error {
	if n := len(errs) - maxFileErrors; n > 0 {
		errs = append(errs[:maxFileErrors:maxFileErrors], fmt.Errorf("and %d more file errors", n))
	}
	return errors.Join(errs...)
}
