package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// CreateSession stores a login session for email and returns its token.
func (s *SQLite) CreateSession(ctx context.Context, email string, expiresAt, now time.Time) (string, error) {
	tok := random(32)
	_, err := s.db.ExecContext(ctx, `INSERT INTO sessions (token_hash, email, created_at, expires_at) VALUES (?, ?, ?, ?)`,
		hash([]byte(tok)), email, ms(now), ms(expiresAt))
	return tok, err
}

// Session returns the email of a live session, or ErrNotFound.
func (s *SQLite) Session(ctx context.Context, token string, now time.Time) (string, error) {
	var email string
	err := s.db.QueryRowContext(ctx, `SELECT email FROM sessions WHERE token_hash = ? AND expires_at > ?`,
		hash([]byte(token)), ms(now)).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return email, err
}

// DeleteSession ends a session; an unknown token is not an error.
func (s *SQLite) DeleteSession(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, hash([]byte(token)))
	return err
}
