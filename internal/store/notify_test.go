package store

import (
	"strings"
	"sync"
	"testing"
	"time"
)

// Tests for handing over notify emails (T12): each is handed over once.

func TestOpenHandsOverNotifyEmailOnce(t *testing.T) {
	for _, oneTime := range []bool{true, false} {
		s, _ := openStore(t)
		c := create(t, s, NewSecret{Meta: []byte("m"), OneTime: oneTime, NotifyEmail: "a@example.com"})
		if _, err := s.OpenSecret(ctx, c.ID, kver, []byte("wrong-verifier-0123456789abcdef0"), t0); err == nil {
			t.Fatal("wrong password opened")
		}
		o, err := s.OpenSecret(ctx, c.ID, kver, ver, t0)
		if err != nil || o.NotifyEmail != "a@example.com" {
			t.Fatalf("one_time=%v: first open = %q, %v", oneTime, o.NotifyEmail, err)
		}
		if oneTime {
			continue
		}
		if o, err := s.OpenSecret(ctx, c.ID, kver, ver, t0); err != nil || o.NotifyEmail != "" {
			t.Fatalf("second open = %q, %v; want no email", o.NotifyEmail, err)
		}
	}
}

func TestOpenWithoutNotifyHasNoEmail(t *testing.T) {
	s, _ := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("m"), OneTime: true})
	if o, err := s.OpenSecret(ctx, c.ID, kver, ver, t0); err != nil || o.NotifyEmail != "" {
		t.Fatalf("open = %q, %v", o.NotifyEmail, err)
	}
}

func newNotifyReq(t *testing.T, s *SQLite) CreatedRequest {
	t.Helper()
	c, err := s.CreateRequest(ctx, NewRequest{Proof: []byte("proof"), ExpiresAt: t0.Add(time.Hour), NotifyEmail: "r@example.com"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func appendX(t *testing.T, s *SQLite, c Created) {
	t.Helper()
	if err := s.AppendPart(ctx, c.ID, c.UploadToken, 0, strings.NewReader("x"), t0); err != nil {
		t.Fatal(err)
	}
}

// The requester's email is handed over by the one call that makes the answer ready.
func TestAnswerHandsOverNotifyEmailOnce(t *testing.T) {
	s, _ := openStore(t)
	r := newNotifyReq(t, s)
	ns := NewSecret{Meta: []byte("m"), Verifier: ver, KeyVerifier: kver, EphPub: []byte("eph")}
	a, err := s.Respond(ctx, r.ID, []byte("proof"), ns, at(t0))
	if err != nil || a.UploadToken != "" || a.NotifyEmail != "r@example.com" || !a.ExpiresAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("text answer = %+v, %v", a, err)
	}

	f := newNotifyReq(t, s)
	ns.HasFile, ns.FileSize = true, 1
	if a, err = s.Respond(ctx, f.ID, []byte("proof"), ns, at(t0)); err != nil || a.UploadToken == "" || a.NotifyEmail != "" {
		t.Fatalf("pending file answer = %+v, %v", a, err)
	}
	appendX(t, s, Created{ID: f.ID, UploadToken: a.UploadToken})
	got := make([]Completed, 8)
	var wg sync.WaitGroup
	for i := range got {
		wg.Go(func() {
			var err error
			if got[i], err = s.CompleteUpload(ctx, f.ID, a.UploadToken, at(t0)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	ready := 0
	for _, c := range got {
		if c.AnswerReady {
			ready++
			if c.NotifyEmail != "r@example.com" || !c.ExpiresAt.Equal(t0.Add(time.Hour)) {
				t.Errorf("ready = %+v", c)
			}
		} else if c != (Completed{}) {
			t.Errorf("repeated complete = %+v", c)
		}
	}
	if ready != 1 {
		t.Errorf("%d completes made the answer ready, want 1", ready)
	}

	// A plain secret keeps its email for the first open.
	c := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 1, NotifyEmail: "a@example.com"})
	appendX(t, s, c)
	if got, err := s.CompleteUpload(ctx, c.ID, c.UploadToken, at(t0)); err != nil || got != (Completed{}) {
		t.Fatalf("plain file = %+v, %v", got, err)
	}
	if o, err := s.OpenSecret(ctx, c.ID, kver, ver, t0); err != nil || o.NotifyEmail != "a@example.com" {
		t.Fatalf("open = %q, %v", o.NotifyEmail, err)
	}
}

// A burned or expired secret or request forgets the creator's email.
func TestBurnAndExpiryClearNotifyEmail(t *testing.T) {
	s, _ := openStore(t)
	burned := create(t, s, NewSecret{Meta: []byte("m"), NotifyEmail: "a@example.com"})
	if _, _, err := s.Burn(ctx, burned.ID, burned.StatusToken, t0); err != nil {
		t.Fatal(err)
	}
	expired := create(t, s, NewSecret{Meta: []byte("m"), NotifyEmail: "a@example.com"})
	attempts := create(t, s, NewSecret{Meta: pwMeta, NotifyEmail: "a@example.com", ExpiresAt: t0.Add(3 * time.Hour)})
	for range MaxFailedAttempts {
		s.OpenSecret(ctx, attempts.ID, kver, []byte("wrong-verifier-0123456789abcdef0"), t0)
	}
	rb, re := newNotifyReq(t, s), newNotifyReq(t, s)
	if _, _, err := s.BurnRequest(ctx, rb.ID, rb.ManageToken, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sweep(ctx, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, q := range []struct{ table, id string }{
		{"secrets", burned.ID}, {"secrets", expired.ID}, {"secrets", attempts.ID}, {"requests", rb.ID}, {"requests", re.ID},
	} {
		var email string
		if err := s.db.QueryRow("SELECT notify_email FROM "+q.table+" WHERE id = ?", q.id).Scan(&email); err != nil || email != "" {
			t.Errorf("%s %s: notify_email %q, %v", q.table, q.id, email, err)
		}
	}
}
