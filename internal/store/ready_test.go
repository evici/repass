package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// syncs counts directory syncs from now on.
func syncs(s *SQLite) *int {
	n := new(int)
	s.syncDir = func(p string) error { *n++; return syncDir(p) }
	return n
}

// Only a text answer with nothing before it skips the directory sync.
func TestFreshTextAnswerSkipsSync(t *testing.T) {
	respond := func(s *SQLite, id string, hasFile bool) error {
		ns := NewSecret{Meta: pwMeta, Verifier: ver, KeyVerifier: kver, EphPub: []byte("eph"), HasFile: hasFile, FileSize: 1}
		_, err := s.Respond(ctx, id, []byte("proof"), ns, at(t0))
		return err
	}
	cases := map[string]struct {
		before func(t *testing.T, s *SQLite, dir, id string)
		file   bool
		want   int
	}{
		"fresh text": {want: 0},
		"fresh file": {file: true, want: 1},
		"replaces a pending answer": {before: func(t *testing.T, s *SQLite, _, id string) {
			respondFile(t, s, id, t0)
		}, want: 1},
		"unsynced deletion queued": {before: func(t *testing.T, s *SQLite, _, id string) {
			respondFile(t, s, id, t0)
			errSync := errors.New("sync failed")
			s.syncDir = func(string) error { return errSync }
			for range 2 {
				wantErr(t, respond(s, id, false), errSync)
			}
		}, want: 1},
		"stray partial file": {before: func(t *testing.T, s *SQLite, dir, id string) {
			if err := os.WriteFile(filepath.Join(dir, "files", id+".part"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			// Its deletion must stay queued if the sync fails.
			errSync := errors.New("sync failed")
			s.syncDir = func(string) error { return errSync }
			wantErr(t, respond(s, id, false), errSync)
		}, want: 1},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s, dir := openStore(t)
			r := newReq(t, s, t0.Add(UploadWindow))
			if c.before != nil {
				c.before(t, s, dir, r.ID)
			}
			n := syncs(s)
			if err := respond(s, r.ID, c.file); err != nil {
				t.Fatal(err)
			}
			if *n != c.want || queued(t, s) != 0 {
				t.Errorf("%d syncs, %d cleanups queued; want %d, 0", *n, queued(t, s), c.want)
			}
			wantFiles(t, dir)
		})
	}
}

// An answer becomes ready together with handing over the email, or not at
// all: a failed or cancelled call leaves both for the retry.
func TestReadyIsAtomicWithNotify(t *testing.T) {
	failures := map[string]func(t *testing.T, s *SQLite, cancel func()) (undo func()){
		"cancelled": func(_ *testing.T, s *SQLite, cancel func()) func() {
			s.syncDir = func(string) error { cancel(); return nil }
			return func() { s.syncDir = syncDir }
		},
		"clearing the email fails": func(t *testing.T, s *SQLite, _ func()) func() {
			exec := func(q string) {
				if _, err := s.db.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
			exec(`CREATE TRIGGER fail BEFORE UPDATE ON requests BEGIN SELECT RAISE(ABORT, 'no'); END`)
			return func() { exec(`DROP TRIGGER fail`) }
		},
	}
	for name, breakIt := range failures {
		for _, hasFile := range []bool{false, true} {
			t.Run(name+map[bool]string{false: ", text", true: ", file"}[hasFile], func(t *testing.T) {
				s, _ := openStore(t)
				r := newNotifyReq(t, s)
				pending := respondFile(t, s, r.ID, t0) // completed, or replaced by a text
				ready := func(ctx context.Context) (string, error) {
					if hasFile {
						c, err := s.CompleteUpload(ctx, r.ID, pending.UploadToken, at(t0))
						return c.NotifyEmail, err
					}
					ns := NewSecret{Meta: pwMeta, Verifier: ver, KeyVerifier: kver, EphPub: []byte("eph")}
					a, err := s.Respond(ctx, r.ID, []byte("proof"), ns, at(t0))
					return a.NotifyEmail, err
				}
				if hasFile {
					appendX(t, s, pending)
				}
				cctx, cancel := context.WithCancel(ctx)
				defer cancel()
				undo := breakIt(t, s, cancel)
				if email, err := ready(cctx); err == nil || email != "" {
					t.Fatalf("broken call = %q, %v", email, err)
				}
				undo()
				if st, err := s.RequestStatus(ctx, r.ID, r.ManageToken, t0); err != nil || st.State != "open" {
					t.Fatalf("after failure: %+v, %v", st, err)
				}
				if email, err := ready(ctx); err != nil || email != "r@example.com" {
					t.Fatalf("retry = %q, %v", email, err)
				}
			})
		}
	}
}

// The clock that decides whether an answer is in time is read after the waits
// for the upload lock, the directory sync and the database's write lock.
func TestReadinessUsesClockAfterWaits(t *testing.T) {
	kinds := map[string]struct {
		file               bool
		lifetime, boundary time.Duration
	}{
		"text, request expiry": {false, 30 * time.Minute, 30 * time.Minute},
		"file, request expiry": {true, 30 * time.Minute, 30 * time.Minute},
		"file, upload window":  {true, 2 * UploadWindow, UploadWindow},
	}
	for name, k := range kinds {
		for _, wait := range []string{"upload lock", "sync"} {
			for _, late := range []bool{true, false} {
				t.Run(name+", "+wait+map[bool]string{true: ", late", false: ", just in time"}[late], func(t *testing.T) {
					s, dir := openStore(t)
					r, err := s.CreateRequest(ctx, NewRequest{Proof: []byte("proof"), ExpiresAt: t0.Add(k.lifetime), NotifyEmail: "r@example.com"}, t0)
					if err != nil {
						t.Fatal(err)
					}
					pending := respondFile(t, s, r.ID, t0) // completed, or replaced by a text
					appendX(t, s, pending)

					after := t0.Add(k.boundary)
					if !late {
						after = after.Add(-time.Millisecond)
					}
					other, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "repass.db"))
					if err != nil {
						t.Fatal(err)
					}
					defer other.Close()
					now, locked := t0, false // locked: the last reading held the write lock
					clock := func() time.Time {
						_, err := other.Exec(`UPDATE requests SET state = state`)
						locked = err != nil
						return now
					}
					ready := func() (string, error) {
						if k.file {
							c, err := s.CompleteUpload(ctx, r.ID, pending.UploadToken, clock)
							return c.NotifyEmail, err
						}
						ns := NewSecret{Meta: pwMeta, Verifier: ver, KeyVerifier: kver, EphPub: []byte("eph")}
						a, err := s.Respond(ctx, r.ID, []byte("proof"), ns, clock)
						return a.NotifyEmail, err
					}

					var email string
					if wait == "sync" {
						s.syncDir = func(p string) error { now = after; return syncDir(p) }
						email, err = ready()
					} else {
						unlock := s.lockUpload(r.ID)
						done := make(chan struct{})
						go func() { defer close(done); email, err = ready() }()
						deadline := time.After(10 * time.Second)
						failure := ""
						for waiting := false; !waiting && failure == ""; {
							s.uploadMu.Lock()
							waiting = s.uploads[r.ID].refs == 2
							s.uploadMu.Unlock()
							if waiting {
								now = after // ready can't read it before unlock
								break
							}
							select {
							case <-done:
								failure = "finished without waiting for the upload lock"
							case <-deadline:
								failure = "did not reach the upload lock in time"
							case <-time.After(time.Millisecond):
							}
						}
						unlock()
						<-done // also on failure, so the goroutine never outlives the test
						if failure != "" {
							t.Fatalf("answer %s: %q, %v", failure, email, err)
						}
					}

					var stored string
					if err := s.db.QueryRow(`SELECT notify_email FROM requests WHERE id = ?`, r.ID).Scan(&stored); err != nil {
						t.Fatal(err)
					}
					if late {
						wantErr(t, err, ErrNotFound)
						if email != "" || stored != "r@example.com" {
							t.Errorf("late answer claimed the email: got %q, stored %q", email, stored)
						}
						mustSweep(t, s, after)
						wantFiles(t, dir)
					} else if err != nil || email != "r@example.com" || stored != "" {
						t.Errorf("answer in time = %q, %v; stored %q", email, err, stored)
					}
					if (!late || wait == "sync") && !locked {
						t.Error("the deciding clock reading was made before the write lock was held")
					}
				})
			}
		}
	}
}
