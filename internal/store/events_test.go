package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"repass/internal/events"
)

// Tests for what the store reports so the api and sweeper can emit events (T11).

func TestBurnReportsWhetherItBurned(t *testing.T) {
	s, _ := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("m"), OneTime: true, HasFile: true, FileSize: 1})
	st, burned, err := s.Burn(ctx, c.ID, c.StatusToken, t0)
	if err != nil || !burned || !st.OneTime || !st.HasFile || !st.ExpiresAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("first burn = %+v, %v, %v", st, burned, err)
	}
	if _, burned, err := s.Burn(ctx, c.ID, c.StatusToken, t0); err != nil || burned {
		t.Fatalf("second burn = %v, %v; want not burned", burned, err)
	}
}

func TestOpenedCarriesExpiry(t *testing.T) {
	s, _ := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("m"), ExpiresAt: t0.Add(2 * time.Hour)})
	o, err := s.OpenSecret(ctx, c.ID, kver, ver, t0)
	if err != nil || !o.ExpiresAt.Equal(t0.Add(2*time.Hour)) {
		t.Fatalf("open = %+v, %v", o, err)
	}
}

// Only the wrong password that burns the secret is ErrBurnedAttempts, and it
// still counts as a wrong password for the API.
func TestBurningWrongPasswordIsReported(t *testing.T) {
	s, _ := openStore(t)
	c := create(t, s, NewSecret{Meta: pwMeta, OneTime: true})
	for i := 1; i <= MaxFailedAttempts; i++ {
		o, err := s.OpenSecret(ctx, c.ID, kver, []byte("wrong"), t0)
		wantErr(t, err, ErrWrongPassword)
		if burns := errors.Is(err, ErrBurnedAttempts); burns != (i == MaxFailedAttempts) {
			t.Fatalf("attempt %d: ErrBurnedAttempts = %v", i, burns)
		}
		if i == MaxFailedAttempts && (!o.OneTime || o.Meta != nil || !o.ExpiresAt.Equal(t0.Add(time.Hour))) {
			t.Fatalf("burning attempt returned %+v", o)
		}
	}
}

func newReq(t *testing.T, s *SQLite, expires time.Time) CreatedRequest {
	t.Helper()
	c, err := s.CreateRequest(ctx, NewRequest{Proof: []byte("proof"), ExpiresAt: expires}, t0)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func answer(t *testing.T, s *SQLite, id string, hasFile bool) {
	t.Helper()
	ns := NewSecret{Meta: pwMeta, Verifier: ver, KeyVerifier: kver, EphPub: []byte("eph"), HasFile: hasFile, FileSize: 1}
	if _, exp, err := s.Respond(ctx, id, []byte("proof"), ns, t0); err != nil || exp.IsZero() {
		t.Fatalf("respond: %v, expires %v", err, exp)
	}
}

func TestBurnRequestReportsWhetherItBurned(t *testing.T) {
	s, _ := openStore(t)
	r := newReq(t, s, t0.Add(time.Hour))
	answer(t, s, r.ID, false)
	req, burned, err := s.BurnRequest(ctx, r.ID, r.ManageToken, t0)
	if err != nil || !burned || req.HasFile || !req.ExpiresAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("first burn = %+v, %v, %v", req, burned, err)
	}
	if _, burned, err := s.BurnRequest(ctx, r.ID, r.ManageToken, t0); err != nil || burned {
		t.Fatalf("second burn = %v, %v; want not burned", burned, err)
	}
}

func find(list []Expired, id string) (Expired, int) {
	var e Expired
	n := 0
	for _, x := range list {
		if x.ID == id {
			e, n = x, n+1
		}
	}
	return e, n
}

// Sweep reports each expiring secret and request once. A request's answer is
// reported as the request, and an opened or burned request is not reported.
func TestSweepReportsSecretsAndRequests(t *testing.T) {
	s, _ := openStore(t)
	sec := create(t, s, NewSecret{Meta: []byte("m"), OneTime: true})
	open := newReq(t, s, t0.Add(time.Hour))
	answered := newReq(t, s, t0.Add(time.Hour))
	answer(t, s, answered.ID, false)
	uploading := newReq(t, s, t0.Add(time.Hour))
	answer(t, s, uploading.ID, true) // file upload never completes
	opened := newReq(t, s, t0.Add(time.Hour))
	answer(t, s, opened.ID, false)
	if _, err := s.OpenRequest(ctx, opened.ID, opened.ManageToken, kver, ver, t0); err != nil {
		t.Fatal(err)
	}
	burned := newReq(t, s, t0.Add(time.Hour))
	if _, _, err := s.BurnRequest(ctx, burned.ID, burned.ManageToken, t0); err != nil {
		t.Fatal(err)
	}
	guessed := newReq(t, s, t0.Add(time.Hour)) // answer burned by wrong passwords
	answer(t, s, guessed.ID, false)
	for range MaxFailedAttempts {
		s.OpenRequest(ctx, guessed.ID, guessed.ManageToken, kver, []byte("wrong"), t0)
	}
	later := newReq(t, s, t0.Add(48*time.Hour))
	abandoned := newReq(t, s, t0.Add(48*time.Hour))
	answer(t, s, abandoned.ID, true) // upload window (1h) lapses; the request stays open

	got, err := s.Sweep(ctx, t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if e, n := find(got, sec.ID); n != 1 || e.Request || !e.OneTime || e.HasFile || !e.ExpiresAt.Equal(t0.Add(time.Hour)) {
		t.Errorf("secret: %+v ×%d", e, n)
	}
	for _, id := range []string{open.ID, answered.ID, uploading.ID} {
		if e, n := find(got, id); n != 1 || !e.Request || e.HasFile || !e.ExpiresAt.Equal(t0.Add(time.Hour)) {
			t.Errorf("request: %+v ×%d", e, n)
		}
	}
	for _, id := range []string{opened.ID, burned.ID, guessed.ID, later.ID, abandoned.ID} {
		if e, n := find(got, id); n != 0 {
			t.Errorf("reported %+v, want nothing", e)
		}
	}
	if len(got) != 4 {
		t.Errorf("got %d entries, want 4: %+v", len(got), got)
	}
	if again, _ := s.Sweep(ctx, t0.Add(time.Hour)); len(again) != 0 {
		t.Fatalf("second sweep re-reported %+v", again)
	}
	got, err = s.Sweep(ctx, t0.Add(48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	_, a := find(got, abandoned.ID)
	_, l := find(got, later.ID)
	if len(got) != 2 || a != 1 || l != 1 {
		t.Fatalf("at 48h got %+v, want the two remaining requests", got)
	}
}

// File errors carry the file path, which is the raw id; logs must see only the id_hash.
func TestFileErrorsHideID(t *testing.T) {
	s, dir := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 1})
	part := filepath.Join(dir, "files", c.ID+".part")
	if err := os.MkdirAll(filepath.Join(part, "x"), 0o700); err != nil { // a directory where the file goes
		t.Fatal(err)
	}
	errAppend := s.AppendPart(ctx, c.ID, c.UploadToken, 0, strings.NewReader("x"), t0)
	_, _, errBurn := s.Burn(ctx, c.ID, c.StatusToken, t0)
	for name, err := range map[string]error{"append": errAppend, "burn": errBurn} {
		if err == nil || strings.Contains(err.Error(), c.ID) || !strings.Contains(err.Error(), events.IDHash(c.ID)) {
			t.Errorf("%s error = %v; want the id_hash and not the id", name, err)
		}
	}
}

// A sweep that fails part way still reports what it already expired, so the
// events aren't lost (those rows are not selected again).
func TestSweepReportsExpiriesBeforeAFailure(t *testing.T) {
	s, dir := openStore(t)
	c := create(t, s, NewSecret{Meta: []byte("m")})
	if err := os.MkdirAll(filepath.Join(dir, "files", c.ID+".part", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	got, err := s.Sweep(ctx, t0.Add(time.Hour))
	if err == nil {
		t.Fatal("sweep succeeded; want the file removal error")
	}
	if _, n := find(got, c.ID); n != 1 || len(got) != 1 {
		t.Fatalf("got %+v, want %s once", got, c.ID)
	}
	if again, _ := s.Sweep(ctx, t0.Add(time.Hour)); len(again) != 0 {
		t.Fatalf("second sweep re-reported %+v", again)
	}
}

// A file that can't be removed doesn't stop the sweep: other files are still
// deleted and later steps still run; the error is returned at the end.
func TestSweepContinuesPastAFileError(t *testing.T) {
	s, dir := openStore(t)
	stuck := create(t, s, NewSecret{Meta: []byte("m")})
	if err := os.MkdirAll(filepath.Join(dir, "files", stuck.ID+".part", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	other := create(t, s, NewSecret{Meta: []byte("m"), HasFile: true, FileSize: 1, ExpiresAt: t0.Add(time.Hour)})
	upload(t, s, other, "x")
	req := newReq(t, s, t0.Add(time.Hour))

	got, err := s.Sweep(ctx, t0.Add(time.Hour))
	if err == nil {
		t.Fatal("sweep succeeded; want the file removal error")
	}
	if strings.Contains(err.Error(), stuck.ID) {
		t.Fatalf("error shows the raw id: %v", err)
	}
	for _, id := range []string{stuck.ID, other.ID, req.ID} {
		if _, n := find(got, id); n != 1 {
			t.Fatalf("got %+v, want %s once", got, id)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "files", other.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("other secret's file not removed: %v", err)
	}
}
