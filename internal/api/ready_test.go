package api

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	env "repass/internal/envelope"
	"repass/internal/events"
	"repass/internal/store"
)

const requester = "requester@example.com"

// readyFixture records request events and notification emails, and what the
// audit log would hold.
type readyFixture struct {
	*fixture
	cfg   Config
	rec   *recorder
	audit *bytes.Buffer
	mails []string // "to event id_hash"
}

func newReadyFixture(t *testing.T, readyEvents bool) *readyFixture {
	t.Helper()
	f := &readyFixture{rec: &recorder{}, audit: &bytes.Buffer{}}
	cfg := defaultCfg
	cfg.ReadyEvents = readyEvents
	cfg.Emit = events.Fanout(f.rec.emit, events.Audit(f.audit))
	cfg.Notify = func(to string, e events.Event) { f.mails = append(f.mails, to+" "+e.Event+" "+e.IDHash) }
	f.cfg = cfg
	f.fixture = newFixture(t, cfg)
	return f
}

// notifyRequest creates a request, valid for a day, whose requester asked for an email.
func (f *readyFixture) notifyRequest(t *testing.T) request {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := env.RespondProof(priv.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	now := f.clock.now()
	c, err := f.st.CreateRequest(t.Context(), store.NewRequest{Proof: proof[:], ExpiresAt: now.Add(24 * time.Hour), NotifyEmail: requester}, now)
	if err != nil {
		t.Fatal(err)
	}
	return request{id: c.ID, manage: c.ManageToken, priv: priv, proof: b64e.EncodeToString(proof[:])}
}

const answerSize = 24

// submit answers r, with a file unless text, and returns the upload token.
func (f *readyFixture) submit(t *testing.T, r request, text bool) string {
	t.Helper()
	var over map[string]any
	if !text {
		over = map[string]any{"file_size": answerSize}
	}
	code, out := f.respond(t, r.id, newResponse(t, r, answer, over))
	wantCode(t, code, out, http.StatusCreated, "")
	tok, _ := out["upload_token"].(string)
	return tok
}

// request.answered reports each submission; request.ready (when enabled) and
// the email report, once, that the answer can be opened.
func TestAnswerReadiness(t *testing.T) {
	const answered, ready = events.RequestAnswered, events.RequestReady
	cases := map[string]struct {
		run    func(t *testing.T, f *readyFixture, r request)
		events []string // with request.ready enabled
	}{
		"text": {func(t *testing.T, f *readyFixture, r request) {
			f.submit(t, r, true)
			code, out := f.respond(t, r.id, newResponse(t, r, answer, nil))
			wantCode(t, code, out, http.StatusConflict, "already_answered")
		}, []string{answered, ready}},
		"file, replaced while pending, completed twice": {func(t *testing.T, f *readyFixture, r request) {
			old := f.submit(t, r, false)
			f.clock.add(time.Minute)
			tok := f.submit(t, r, false)
			submitted := rfc3339(f.clock.now())
			f.clock.add(time.Minute)
			wantRec(t, f.complete(t, r.id, old), http.StatusNotFound, "not_found")
			wantRec(t, f.complete(t, r.id, tok), http.StatusBadRequest, "size_mismatch")
			if st := f.requestStatus(t, r); st["state"] != "open" || st["answered_at"] != nil || len(f.mails) != 0 {
				t.Fatalf("while pending: status %v, mails %v", st, f.mails)
			}
			f.uploadAll(t, r.id, tok, randBytes(answerSize))
			wantRec(t, f.complete(t, r.id, tok), http.StatusNoContent, "")
			if st := f.requestStatus(t, r); st["state"] != "answered" || st["answered_at"] != submitted {
				t.Fatalf("status = %v, want answered, submitted at %s", st, submitted)
			}
		}, []string{answered, answered, ready}},
		"file, abandoned, then text": {func(t *testing.T, f *readyFixture, r request) {
			tok := f.submit(t, r, false)
			wantRec(t, f.putPart(t, r.id, tok, 0, randBytes(answerSize)), http.StatusNoContent, "")
			f.clock.add(store.UploadWindow)
			if _, err := f.st.Sweep(t.Context(), f.clock.now()); err != nil {
				t.Fatal(err)
			}
			wantRec(t, f.complete(t, r.id, tok), http.StatusNotFound, "not_found")
			if len(f.mails) != 0 {
				t.Fatalf("mails for an abandoned answer: %v", f.mails)
			}
			f.submit(t, r, true)
			wantRec(t, f.complete(t, r.id, tok), http.StatusNotFound, "not_found")
		}, []string{answered, answered, ready}},
		"file, burned while pending": {func(t *testing.T, f *readyFixture, r request) {
			tok := f.submit(t, r, false)
			wantRec(t, f.putPart(t, r.id, tok, 0, randBytes(answerSize)), http.StatusNoContent, "")
			code, _ := f.req(t, "DELETE", "/api/requests/"+r.id, manage(r.manage), nil)
			wantCode(t, code, nil, http.StatusNoContent, "")
			wantRec(t, f.complete(t, r.id, tok), http.StatusNotFound, "not_found")
		}, []string{answered, events.RequestBurned}},
	}
	for name, c := range cases {
		for _, enabled := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, ready events %v", name, enabled), func(t *testing.T) {
				f := newReadyFixture(t, enabled)
				r := f.notifyRequest(t)
				expires := f.clock.now().Add(24 * time.Hour)
				c.run(t, f, r)

				var got []string
				for _, e := range f.rec.ev {
					got = append(got, e.Event)
					if e.IDHash != events.IDHash(r.id) || e.ExpiresAt == nil || !e.ExpiresAt.Equal(expires) {
						t.Errorf("event %+v", e)
					}
				}
				want, becameReady := c.events, slices.Contains(c.events, ready)
				if !enabled {
					want = slices.DeleteFunc(slices.Clone(want), func(e string) bool { return e == ready })
				}
				if !slices.Equal(got, want) {
					t.Errorf("events = %v, want %v", got, want)
				}
				var wantMails []string
				if becameReady {
					wantMails = []string{requester + " " + answered + " " + events.IDHash(r.id)}
				}
				if !slices.Equal(f.mails, wantMails) {
					t.Errorf("mails = %v, want %v", f.mails, wantMails)
				}
				for _, e := range f.rec.named(ready) {
					if hasFile := strings.Contains(name, "completed"); e.HasFile == nil || *e.HasFile != hasFile || e.OneTime != nil {
						t.Errorf("ready event = %+v, want has_file %v", e, hasFile)
					}
				}
				for _, raw := range []string{r.id, r.manage, r.proof, requester} {
					if strings.Contains(f.audit.String(), raw) {
						t.Errorf("audit log contains %q", raw)
					}
				}
			})
		}
	}
}

// Completing a plain file secret is not an answer.
func TestPlainFileIsNoReadyEvent(t *testing.T) {
	f := newReadyFixture(t, true)
	f.uploadedFile(t, answerSize, true)
	if got := f.rec.named(events.RequestReady); len(got) != 0 || len(f.mails) != 0 {
		t.Fatalf("events %+v, mails %v", got, f.mails)
	}
}

// An email stored before notifications were turned off is dropped, not sent.
func TestReadyWithNotificationsTurnedOff(t *testing.T) {
	f := newReadyFixture(t, false)
	r := f.notifyRequest(t)
	f.h = New(f.st, defaultCfg, f.clock.now)
	f.submit(t, r, true)
	if len(f.mails) != 0 {
		t.Fatalf("mails = %v", f.mails)
	}
}

// Creates return the expiry that status shows, also with a fractional clock.
func TestCreateReturnsExpiry(t *testing.T) {
	f := newFixture(t, defaultCfg)
	f.clock.add(999_999_999 * time.Nanosecond)
	const want = "2027-01-15T09:00:00Z"
	for _, over := range []map[string]any{nil, {"file_size": 100}} {
		id, out := f.create(t, over)
		f.clock.add(time.Minute) // e.g. a slow upload
		if st := f.status(t, id, out["status_token"].(string)); out["expires_at"] != want || st["expires_at"] != want {
			t.Errorf("secret expires_at: create %v, status %v, want %s", out["expires_at"], st["expires_at"], want)
		}
		f.clock.add(-time.Minute)
	}
	code, out := f.do(t, "POST", "/api/requests", map[string]any{"expires_in": 3600, "respond_proof": b64e.EncodeToString(randBytes(32))})
	wantCode(t, code, out, http.StatusCreated, "")
	st := f.requestStatus(t, request{id: out["id"].(string), manage: out["manage_token"].(string)})
	if out["expires_at"] != want || st["expires_at"] != want {
		t.Errorf("request expires_at: create %v, status %v, want %s", out["expires_at"], st["expires_at"], want)
	}
}

// An answer that reaches its expiry or the end of its upload window while the
// server works on it is neither submitted nor ready.
func TestAnswerOutlivedByRequest(t *testing.T) {
	const day = 24 * time.Hour
	for name, c := range map[string]struct {
		file, complete bool
		wait           time.Duration
		state          string
	}{
		"text, request expires":          {false, false, day, "expired"},
		"file, request expires":          {true, false, day, "expired"},
		"completion, request expires":    {true, true, day, "expired"},
		"completion, upload window ends": {true, true, store.UploadWindow, "open"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newReadyFixture(t, true)
			r := f.notifyRequest(t)
			var tok string
			if c.complete {
				tok = f.submit(t, r, false)
				wantRec(t, f.putPart(t, r.id, tok, 0, randBytes(answerSize)), http.StatusNoContent, "")
			}
			before := len(f.rec.ev)

			// The wait comes right after the first reading of the clock.
			normal, waited := f.h, false
			f.h = New(f.st, f.cfg, func() time.Time {
				now := f.clock.now()
				if !waited {
					waited = true
					f.clock.add(c.wait)
				}
				return now
			})
			if c.complete {
				wantRec(t, f.complete(t, r.id, tok), http.StatusNotFound, "not_found")
			} else {
				var over map[string]any
				if c.file {
					over = map[string]any{"file_size": answerSize}
				}
				code, out := f.respond(t, r.id, newResponse(t, r, answer, over))
				wantCode(t, code, out, http.StatusNotFound, "not_found")
			}
			f.h = normal

			if len(f.rec.ev) != before || len(f.mails) != 0 {
				t.Errorf("events %+v, mails %v", f.rec.ev[before:], f.mails)
			}
			if st := f.requestStatus(t, r); st["state"] != c.state {
				t.Errorf("status = %v, want %s", st, c.state)
			}
			if c.state == "open" { // the email is still there for the next answer
				f.submit(t, r, true)
				if len(f.mails) != 1 {
					t.Errorf("mails after a new answer = %v, want 1", f.mails)
				}
			}
		})
	}
}
