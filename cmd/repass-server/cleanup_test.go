package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"repass/internal/events"
	"repass/internal/server"
	"repass/internal/store"
)

func captureLog(f func()) string {
	var b bytes.Buffer
	log.SetOutput(&b)
	defer log.SetOutput(os.Stderr)
	f()
	return b.String()
}

// failingSweeper fails every call and stops the loop after the first cleanup.
type failingSweeper struct {
	err  error
	stop func()
}

func (s failingSweeper) Sweep(context.Context, time.Time) ([]store.Expired, error) {
	return nil, s.err
}

func (s failingSweeper) CleanUp(context.Context, time.Time) (bool, error) {
	s.stop()
	return false, s.err
}

type codeError int

func (c codeError) Error() string { return "row private-id" }
func (c codeError) Code() int     { return int(c) }

// Sweep errors can carry ids and paths; the log names only the kind of failure.
func TestSweepLogIsRedacted(t *testing.T) {
	file := &os.PathError{Op: "remove", Path: "/data/private-id", Err: syscall.EACCES}
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"file":     {file, "permission denied"},
		"database": {fmt.Errorf("private-id: %w", codeError(5)), "database error 5"},
		"both":     {errors.Join(file, codeError(5)), "permission denied, database error 5"},
		"other":    {errors.New("private-id"), "unknown error"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			ticks := make(chan time.Time, 1)
			ticks <- time.Unix(1_800_000_000, 0)
			var failed []string
			st := countedSweeper{failingSweeper{c.err, cancel}, func(op string) { failed = append(failed, op) }}
			got := captureLog(func() { sweepOn(ctx, st, ticks, func(events.Event) {}) })
			if !slices.Equal(failed, []string{server.OpSweep, server.OpCleanup}) {
				t.Errorf("counted %q, want one sweep and one cleanup", failed)
			}
			if strings.Count(got, c.want) != 2 {
				t.Errorf("log lacks %q for the sweep and the cleanup", c.want)
			}
			if strings.Contains(got, "private-id") || strings.Contains(got, "/data") {
				t.Error("log shows an id or path")
			}
		})
	}
}
