package store

import (
	"strings"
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

func TestTakeAnswerNotify(t *testing.T) {
	s, _ := openStore(t)
	newNotifyReq := func() CreatedRequest {
		c, err := s.CreateRequest(ctx, NewRequest{Proof: []byte("proof"), ExpiresAt: t0.Add(time.Hour), NotifyEmail: "r@example.com"}, t0)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	take := func(id string) string {
		t.Helper()
		email, err := s.TakeAnswerNotify(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return email
	}

	// Unanswered: nothing yet.
	r := newNotifyReq()
	if got := take(r.ID); got != "" {
		t.Fatalf("unanswered = %q", got)
	}
	// Text answer: once.
	answer(t, s, r.ID, false)
	if got := take(r.ID); got != "r@example.com" {
		t.Fatalf("answered = %q", got)
	}
	if got := take(r.ID); got != "" {
		t.Fatalf("second take = %q", got)
	}

	// File answer: only after the upload completes.
	f := newNotifyReq()
	ns := NewSecret{Meta: []byte("m"), Verifier: ver, KeyVerifier: kver, EphPub: []byte("eph"), HasFile: true, FileSize: 1}
	tok, _, err := s.Respond(ctx, f.ID, []byte("proof"), ns, t0)
	if err != nil {
		t.Fatal(err)
	}
	if got := take(f.ID); got != "" {
		t.Fatalf("pending file answer = %q", got)
	}
	if err := s.AppendPart(ctx, f.ID, tok, 0, strings.NewReader("x"), t0); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteUpload(ctx, f.ID, tok, t0); err != nil {
		t.Fatal(err)
	}
	if got := take(f.ID); got != "r@example.com" {
		t.Fatalf("completed file answer = %q", got)
	}

	// A plain secret's id has no request.
	c := create(t, s, NewSecret{Meta: []byte("m"), NotifyEmail: "a@example.com"})
	if got := take(c.ID); got != "" {
		t.Fatalf("plain secret = %q", got)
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
	attempts := create(t, s, NewSecret{Meta: []byte("m"), NotifyEmail: "a@example.com", ExpiresAt: t0.Add(3 * time.Hour)})
	for range MaxFailedAttempts {
		s.OpenSecret(ctx, attempts.ID, kver, []byte("wrong-verifier-0123456789abcdef0"), t0)
	}
	mk := func() CreatedRequest {
		c, err := s.CreateRequest(ctx, NewRequest{Proof: []byte("proof"), ExpiresAt: t0.Add(time.Hour), NotifyEmail: "r@example.com"}, t0)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	rb, re := mk(), mk()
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
