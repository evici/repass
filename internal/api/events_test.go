package api

import (
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"repass/internal/events"
	"repass/internal/store"
)

// recorder collects emitted events.
type recorder struct {
	mu sync.Mutex
	ev []events.Event
}

func (r *recorder) emit(e events.Event) { r.mu.Lock(); r.ev = append(r.ev, e); r.mu.Unlock() }

func (r *recorder) named(name string) []events.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []events.Event
	for _, e := range r.ev {
		if e.Event == name {
			out = append(out, e)
		}
	}
	return out
}

// blockFiles makes removing a secret's files fail: a non-empty directory
// sits where its partial upload would be.
func (f *fixture) blockFiles(t *testing.T, id string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(f.dir, "files", id+".part", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
}

// A burn that commits but then fails to delete files still emits its event.
func TestBurnEmitsEvenWhenFileCleanupFails(t *testing.T) {
	rec := &recorder{}
	cfg := defaultCfg
	cfg.Emit = rec.emit
	f := newFixture(t, cfg)

	id, out := f.create(t, nil)
	f.blockFiles(t, id)
	code, _, _ := f.withToken(t, "DELETE", "/api/secrets/"+id, out["status_token"].(string))
	if code != http.StatusInternalServerError {
		t.Fatalf("burn = %d, want 500 from the failed cleanup", code)
	}
	if got := rec.named(events.SecretBurned); len(got) != 1 || got[0].Reason != "creator" || got[0].IDHash != events.IDHash(id) {
		t.Fatalf("burn events = %+v", got)
	}

	id, _ = f.create(t, map[string]any{"meta": pwEnvelope(64)})
	f.blockFiles(t, id)
	for range store.MaxFailedAttempts {
		code, out := f.open(t, id, keyVerifier) // the key verifier is not the verifier: a wrong password
		wantCode(t, code, out, http.StatusForbidden, "wrong_password")
	}
	if got := rec.named(events.SecretBurned); len(got) != 2 || got[1].Reason != "attempts" || got[1].IDHash != events.IDHash(id) {
		t.Fatalf("burn events = %+v", got)
	}
	r := f.newRequest(t, "", nil)
	f.blockFiles(t, r.id)
	code, _ = f.req(t, "DELETE", "/api/requests/"+r.id, manage(r.manage), nil)
	if code != http.StatusInternalServerError {
		t.Fatalf("burn request = %d, want 500 from the failed cleanup", code)
	}
	if got := rec.named(events.RequestBurned); len(got) != 1 || got[0].Reason != "creator" || got[0].IDHash != events.IDHash(r.id) {
		t.Fatalf("request burn events = %+v", got)
	}
}
