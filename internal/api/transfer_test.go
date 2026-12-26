package api

import (
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"slices"
	"testing"
	"time"
)

// sharedTransfer is the server's side of testdata/vectors/transfer.json, which
// also pins how the CLI and the web client react to it.
type sharedTransfer struct {
	MaxPartBytes int            `json:"max_part_bytes"`
	Errors       map[string]int `json:"errors"`
	Create       struct {
		Now       time.Time         `json:"now"`
		ExpiresIn int64             `json:"expires_in"`
		Response  map[string]string `json:"response"`
	} `json:"create"`
}

func loadTransfer(t *testing.T) (s sharedTransfer) {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/vectors/transfer.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSharedUploadErrors(t *testing.T) {
	shared := loadTransfer(t)
	f := newFixture(t, defaultCfg)
	id, token := f.createFile(t, int64(2*shared.MaxPartBytes), nil)
	wantRec(t, f.putPart(t, id, token, 0, randBytes(shared.MaxPartBytes+1)), shared.Errors["too_large"], "too_large")
	wantRec(t, f.putPart(t, id, token, 0, randBytes(shared.MaxPartBytes)), http.StatusNoContent, "")
	wantRec(t, f.putPart(t, id, token, 0, randBytes(1)), shared.Errors["out_of_order"], "out_of_order")
	wantRec(t, f.putPart(t, id, "wrong", 1, randBytes(1)), shared.Errors["not_found"], "not_found")

	r := f.newRequest(t, "", nil)
	f.respond(t, r.id, newResponse(t, r, answer, nil))
	code, out := f.respond(t, r.id, newResponse(t, r, answer, nil))
	wantCode(t, code, out, shared.Errors["already_answered"], "already_answered")

	captureLog(t)
	f.st.Close()
	wantRec(t, f.putPart(t, id, token, 1, randBytes(1)), shared.Errors["internal"], "internal")
}

// The create response shows the expiry in whole seconds, never later than the
// moment the secret really expires.
func TestSharedCreateResponse(t *testing.T) {
	shared := loadTransfer(t).Create
	f := newFixture(t, defaultCfg)
	f.clock.t = shared.Now
	id, out := f.create(t, map[string]any{"expires_in": shared.ExpiresIn, "file_size": 24, "one_time": false})
	if got, want := slices.Sorted(maps.Keys(out)), slices.Sorted(maps.Keys(shared.Response)); !slices.Equal(got, want) {
		t.Fatalf("fields = %v, want %v", got, want)
	}
	if out["expires_at"] != shared.Response["expires_at"] {
		t.Fatalf("expires_at = %v, want %s", out["expires_at"], shared.Response["expires_at"])
	}
	f.uploadAll(t, id, out["upload_token"].(string), randBytes(24))

	shown, err := time.Parse(time.RFC3339, shared.Response["expires_at"])
	if err != nil {
		t.Fatal(err)
	}
	expires := shared.Now.Add(time.Duration(shared.ExpiresIn) * time.Second)
	for _, at := range []time.Time{shown, expires.Add(-time.Millisecond)} {
		f.clock.t = at
		code, out := f.open(t, id, verifier)
		wantCode(t, code, out, http.StatusOK, "")
	}
	f.clock.t = expires
	code, out := f.open(t, id, verifier)
	wantCode(t, code, out, http.StatusNotFound, "not_found")
}
