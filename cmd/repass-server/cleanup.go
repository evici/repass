package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"time"

	"repass/internal/server"
	"repass/internal/store"
)

// countedSweeper reports each failed run to failed.
type countedSweeper struct {
	sweeper
	failed func(op string)
}

func (s countedSweeper) Sweep(ctx context.Context, now time.Time) ([]store.Expired, error) {
	expired, err := s.sweeper.Sweep(ctx, now)
	if err != nil {
		s.failed(server.OpSweep)
	}
	return expired, err
}

func (s countedSweeper) CleanUp(ctx context.Context, now time.Time) (bool, error) {
	more, err := s.sweeper.CleanUp(ctx, now)
	if err != nil {
		s.failed(server.OpCleanup)
	}
	return more, err
}

// sweepReason describes a sweep error for the log by the system's and the
// database's error codes; the full text can hold ids and paths.
func sweepReason(err error) string {
	var kinds []string
	var errno syscall.Errno
	if errors.As(err, &errno) {
		kinds = append(kinds, errno.Error())
	}
	var db interface {
		error
		Code() int
	}
	if errors.As(err, &db) {
		kinds = append(kinds, fmt.Sprintf("database error %d", db.Code()))
	}
	if errors.Is(err, context.Canceled) {
		kinds = append(kinds, "cancelled")
	}
	if len(kinds) == 0 {
		return "unknown error"
	}
	return strings.Join(kinds, ", ")
}
