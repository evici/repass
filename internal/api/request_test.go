package api

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	env "repass/internal/envelope"
)

// req sends method path with optional headers and JSON body, and returns the
// code and the decoded body (nil when empty).
func (f *fixture) req(t *testing.T, method, path string, headers map[string]string, body any) (int, map[string]any) {
	t.Helper()
	var r io.Reader
	if body != nil {
		buf, _ := json.Marshal(body)
		r = bytes.NewReader(buf)
	}
	q := httptest.NewRequest(method, path, r)
	for k, v := range headers {
		q.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, q)
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("%s %s: Cache-Control = %q", method, path, cc)
	}
	var out map[string]any
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s %s: body %q is not JSON: %v", method, path, rec.Body.String(), err)
		}
	}
	return rec.Code, out
}

// request is a secret request as its requester holds it.
type request struct {
	id, manage string
	priv       *ecdh.PrivateKey
	proof      string
}

func (r request) pub() []byte { return r.priv.PublicKey().Bytes() }

func manage(token string) map[string]string { return map[string]string{"X-Manage-Token": token} }

// newRequest creates a request with a fresh key pair. A non-empty label is
// sealed with the pair's label key; over changes the body.
func (f *fixture) newRequest(t *testing.T, label string, over map[string]any) request {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()
	proof, _ := env.RespondProof(pub)
	body := map[string]any{"expires_in": 3600, "respond_proof": b64e.EncodeToString(proof[:])}
	if label != "" {
		lk, _ := env.NewLabelKey(pub)
		sealed, err := lk.Seal(rand.Reader, []byte(label))
		if err != nil {
			t.Fatal(err)
		}
		body["label"] = b64e.EncodeToString(sealed)
	}
	for k, v := range over {
		if v == nil {
			delete(body, k)
		} else {
			body[k] = v
		}
	}
	code, out := f.req(t, "POST", "/api/requests", nil, body)
	wantCode(t, code, out, http.StatusCreated, "")
	id, _ := out["id"].(string)
	tok, _ := out["manage_token"].(string)
	if id == "" || tok == "" {
		t.Fatalf("create request = %v", out)
	}
	return request{id: id, manage: tok, priv: priv, proof: body["respond_proof"].(string)}
}

// newResponse encrypts meta for r's public key, as a responder does, and
// returns the response body.
func newResponse(t *testing.T, r request, meta string, over map[string]any) map[string]any {
	t.Helper()
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := env.ResponderKeys(eph, r.pub())
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := ks.SealMeta(rand.Reader, []byte(meta))
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"respond_proof": r.proof,
		"eph_pub":       b64e.EncodeToString(eph.PublicKey().Bytes()),
		"meta":          b64e.EncodeToString(sealed),
		"verifier":      b64e.EncodeToString(ks.Verifier[:]),
		"key_verifier":  b64e.EncodeToString(ks.KeyVerifier[:]),
	}
	for k, v := range over {
		if v == nil {
			delete(body, k)
		} else {
			body[k] = v
		}
	}
	return body
}

func (f *fixture) respond(t *testing.T, id string, body map[string]any) (int, map[string]any) {
	t.Helper()
	return f.req(t, "POST", "/api/requests/"+id+"/response", nil, body)
}

func (f *fixture) requestStatus(t *testing.T, r request) map[string]any {
	t.Helper()
	code, out := f.req(t, "GET", "/api/requests/"+r.id+"/status", manage(r.manage), nil)
	wantCode(t, code, out, http.StatusOK, "")
	return out
}

func (f *fixture) requestInfo(t *testing.T, id string) (int, map[string]any) {
	t.Helper()
	return f.req(t, "GET", "/api/requests/"+id, nil, nil)
}

// requesterKeys derives the answer's keys from the requester's private key and eph_pub.
func requesterKeys(t *testing.T, r request, ephPub any) env.Keys {
	t.Helper()
	s, _ := ephPub.(string)
	eph, err := b64e.DecodeString(s)
	if err != nil {
		t.Fatalf("eph_pub %v: %v", ephPub, err)
	}
	ks, err := env.RequesterKeys(r.priv, eph)
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

func (f *fixture) openRequest(t *testing.T, r request, ks env.Keys) (int, map[string]any) {
	t.Helper()
	return f.req(t, "POST", "/api/requests/"+r.id+"/open", manage(r.manage), map[string]any{
		"key_verifier": b64e.EncodeToString(ks.KeyVerifier[:]),
		"verifier":     b64e.EncodeToString(ks.Verifier[:]),
	})
}

const answer = `{"k":"text","text":"hunter2"}`

// R10.1–R10.3 (API level): the responder reads the label and answers; the
// requester sees the state, derives the key from eph_pub, opens the answer
// once, and decrypts it.
func TestRequestRoundTrip(t *testing.T) {
	f := newFixture(t, defaultCfg)
	r := f.newRequest(t, "staging DB password", nil)

	code, info := f.requestInfo(t, r.id)
	wantCode(t, code, info, http.StatusOK, "")
	if info["state"] != "open" || info["expires_at"] != "2027-01-15T09:00:00Z" {
		t.Fatalf("info = %v", info)
	}
	sealed, _ := b64e.DecodeString(info["label"].(string))
	lk, _ := env.NewLabelKey(r.pub())
	if got, err := lk.Open(sealed); err != nil || string(got) != "staging DB password" {
		t.Fatalf("label = %q, %v", got, err)
	}
	if st := f.requestStatus(t, r); st["state"] != "open" || st["eph_pub"] != nil || st["answered_at"] != nil {
		t.Fatalf("status before answer = %v", st)
	}

	f.clock.add(time.Minute)
	code, out := f.respond(t, r.id, newResponse(t, r, answer, nil))
	wantCode(t, code, out, http.StatusCreated, "")
	if _, ok := out["upload_token"]; ok {
		t.Fatalf("text response got an upload token: %v", out)
	}
	if _, info := f.requestInfo(t, r.id); info["state"] != "answered" {
		t.Fatalf("info after answer = %v", info)
	}
	st := f.requestStatus(t, r)
	if st["state"] != "answered" || st["has_file"] != false || st["answered_at"] != "2027-01-15T08:01:00Z" ||
		st["created_at"] != "2027-01-15T08:00:00Z" || st["expires_at"] != "2027-01-15T09:00:00Z" || st["opened_at"] != nil {
		t.Fatalf("status after answer = %v", st)
	}

	ks := requesterKeys(t, r, st["eph_pub"])
	code, opened := f.openRequest(t, r, ks)
	wantCode(t, code, opened, http.StatusOK, "")
	if opened["eph_pub"] != st["eph_pub"] || opened["one_time"] != true {
		t.Fatalf("open = %v", opened)
	}
	meta, _ := b64e.DecodeString(opened["meta"].(string))
	if got, err := ks.OpenMeta(meta); err != nil || string(got) != answer {
		t.Fatalf("answer = %q, %v", got, err)
	}

	code, out = f.openRequest(t, r, ks)
	wantCode(t, code, out, http.StatusNotFound, "not_found")
	if st := f.requestStatus(t, r); st["state"] != "opened" || st["opened_at"] != "2027-01-15T08:01:00Z" {
		t.Fatalf("status after open = %v", st)
	}
}

// R10.2: a request accepts one answer; a second, sequential or concurrent, is 409.
func TestSecondResponseIs409(t *testing.T) {
	f := newFixture(t, defaultCfg)
	r := f.newRequest(t, "", nil)
	code, out := f.respond(t, r.id, newResponse(t, r, answer, nil))
	wantCode(t, code, out, http.StatusCreated, "")
	code, out = f.respond(t, r.id, newResponse(t, r, answer, nil))
	wantCode(t, code, out, http.StatusConflict, "already_answered")

	r = f.newRequest(t, "", nil)
	var wg sync.WaitGroup
	codes := make(chan int, 20)
	for range 20 {
		wg.Go(func() {
			code, _ := f.respond(t, r.id, newResponse(t, r, answer, nil))
			codes <- code
		})
	}
	wg.Wait()
	close(codes)
	won := 0
	for c := range codes {
		switch c {
		case http.StatusCreated:
			won++
		case http.StatusConflict:
		default:
			t.Errorf("concurrent response = %d", c)
		}
	}
	if won != 1 {
		t.Fatalf("%d responses accepted, want 1", won)
	}
}

// Answering needs the respond proof from the responder link, not just the id.
func TestResponseNeedsProof(t *testing.T) {
	f := newFixture(t, defaultCfg)
	r := f.newRequest(t, "", nil)
	other := b64e.EncodeToString(randBytes(32))
	for _, proof := range []any{other, nil} {
		code, out := f.respond(t, r.id, newResponse(t, r, answer, map[string]any{"respond_proof": proof}))
		if proof == nil {
			wantCode(t, code, out, http.StatusBadRequest, "bad_request")
		} else {
			wantCode(t, code, out, http.StatusNotFound, "not_found")
		}
	}
	if st := f.requestStatus(t, r); st["state"] != "open" {
		t.Fatalf("status = %v", st)
	}
	code, out := f.respond(t, "nope", newResponse(t, r, answer, nil))
	wantCode(t, code, out, http.StatusNotFound, "not_found")
}

// R10.5: an expired or burned request rejects responses with 404, and the
// responder view is gone too.
func TestExpiredOrBurnedRequestRejectsResponse(t *testing.T) {
	f := newFixture(t, defaultCfg)
	expired := f.newRequest(t, "x", nil)
	f.clock.add(time.Hour)
	burned := f.newRequest(t, "x", nil)
	code, _ := f.req(t, "DELETE", "/api/requests/"+burned.id, manage(burned.manage), nil)
	if code != http.StatusNoContent {
		t.Fatalf("burn = %d", code)
	}
	for name, r := range map[string]request{"expired": expired, "burned": burned} {
		code, out := f.respond(t, r.id, newResponse(t, r, answer, nil))
		wantCode(t, code, out, http.StatusNotFound, "not_found")
		code, out = f.requestInfo(t, r.id)
		wantCode(t, code, out, http.StatusNotFound, "not_found")
		if st := f.requestStatus(t, r); st["state"] != name || st["label"] != nil {
			t.Fatalf("%s status = %v", name, st)
		}
	}
}

// The answer opens only for the manage-token holder, and never through the
// plain secret endpoints, which a responder could otherwise use to consume it.
func TestRequestOpenNeedsManageToken(t *testing.T) {
	f := newFixture(t, defaultCfg)
	r := f.newRequest(t, "", nil)
	resp := newResponse(t, r, answer, nil)
	ks := requesterKeys(t, r, resp["eph_pub"])
	code, out := f.openRequest(t, r, ks)
	wantCode(t, code, out, http.StatusNotFound, "not_found") // not answered yet

	code, out = f.respond(t, r.id, resp)
	wantCode(t, code, out, http.StatusCreated, "")
	for _, tok := range []string{"", "wrong"} {
		code, out := f.req(t, "POST", "/api/requests/"+r.id+"/open", manage(tok), map[string]any{
			"key_verifier": resp["key_verifier"], "verifier": resp["verifier"],
		})
		wantCode(t, code, out, http.StatusNotFound, "not_found")
		code, out = f.req(t, "GET", "/api/requests/"+r.id+"/status", manage(tok), nil)
		wantCode(t, code, out, http.StatusNotFound, "not_found")
		code, out = f.req(t, "DELETE", "/api/requests/"+r.id, manage(tok), nil)
		wantCode(t, code, out, http.StatusNotFound, "not_found")
	}
	code, out = f.openWith(t, r.id, resp["key_verifier"].(string), resp["verifier"].(string))
	wantCode(t, code, out, http.StatusNotFound, "not_found")
	code, _, out = f.withToken(t, "GET", "/api/secrets/"+r.id+"/status", r.manage)
	wantCode(t, code, out, http.StatusNotFound, "not_found")

	wrong := ks
	wrong.KeyVerifier[0] ^= 1
	code, out = f.openRequest(t, r, wrong)
	wantCode(t, code, out, http.StatusForbidden, "wrong_key")
	code, out = f.openRequest(t, r, ks)
	wantCode(t, code, out, http.StatusOK, "")
}

// R10.2/R10.3 with a file: the answer's file goes through the secret file
// endpoints under the request id, and the request counts as answered only
// once the upload is complete.
func TestFileResponse(t *testing.T) {
	f := newFixture(t, defaultCfg)
	r := f.newRequest(t, "", nil)
	resp := newResponse(t, r, `{"k":"file","name":"id_ed25519","type":"","size":5}`, nil)
	ks := requesterKeys(t, r, resp["eph_pub"])
	var ct bytes.Buffer
	w, _ := ks.NewWriter(rand.Reader, &ct)
	w.Write([]byte("hello"))
	w.Close()
	resp["file_size"] = ct.Len()

	code, out := f.respond(t, r.id, resp)
	wantCode(t, code, out, http.StatusCreated, "")
	token, _ := out["upload_token"].(string)
	if token == "" {
		t.Fatalf("response = %v", out)
	}
	if st := f.requestStatus(t, r); st["state"] != "open" {
		t.Fatalf("status while uploading = %v", st)
	}
	code, out = f.openRequest(t, r, ks)
	wantCode(t, code, out, http.StatusNotFound, "not_found")

	f.uploadAll(t, r.id, token, ct.Bytes())
	if st := f.requestStatus(t, r); st["state"] != "answered" || st["has_file"] != true {
		t.Fatalf("status after upload = %v", st)
	}
	code, out = f.openRequest(t, r, ks)
	wantCode(t, code, out, http.StatusOK, "")
	dl, _ := out["download_token"].(string)
	rec := f.download(t, r.id, dl)
	wantRec(t, rec, http.StatusOK, "")
	plain, err := io.ReadAll(must(ks.NewReader(rec.Body)))
	if err != nil || string(plain) != "hello" {
		t.Fatalf("file = %q, %v", plain, err)
	}
	wantRec(t, f.download(t, r.id, dl), http.StatusNotFound, "not_found")
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// A response whose file upload never completes doesn't use up the request:
// a new response replaces it, now or after the stalled upload is swept, and
// the old upload token stops working.
func TestPendingResponseIsReplaced(t *testing.T) {
	f := newFixture(t, defaultCfg)
	r := f.newRequest(t, "", nil)
	upload := func() string {
		code, out := f.respond(t, r.id, newResponse(t, r, answer, map[string]any{"file_size": 100}))
		wantCode(t, code, out, http.StatusCreated, "")
		return out["upload_token"].(string)
	}
	first := upload()
	wantRec(t, f.putPart(t, r.id, first, 0, make([]byte, 10)), http.StatusNoContent, "")
	second := upload()
	wantRec(t, f.putPart(t, r.id, first, 1, make([]byte, 10)), http.StatusNotFound, "not_found")
	wantRec(t, f.putPart(t, r.id, second, 0, make([]byte, 100)), http.StatusNoContent, "")

	f.clock.add(2 * time.Hour)
	r = f.newRequest(t, "", map[string]any{"expires_in": 86400})
	upload()
	f.clock.add(61 * time.Minute)
	if _, err := f.st.Sweep(t.Context(), f.clock.now()); err != nil {
		t.Fatal(err)
	}
	if st := f.requestStatus(t, r); st["state"] != "open" {
		t.Fatalf("status after stalled upload swept = %v", st)
	}
	code, out := f.respond(t, r.id, newResponse(t, r, answer, nil))
	wantCode(t, code, out, http.StatusCreated, "")
}

// R10.4 (API level): the server stores the label only as ciphertext, and
// nothing it stores contains the requester's public key.
func TestLabelStoredAsCiphertext(t *testing.T) {
	f := newFixture(t, defaultCfg)
	r := f.newRequest(t, "Wi-Fi password for the Riga office", nil)
	code, out := f.respond(t, r.id, newResponse(t, r, answer, nil))
	wantCode(t, code, out, http.StatusCreated, "")
	scanData(t, f.dir, []byte("Riga office"), "label plaintext")
	scanData(t, f.dir, r.pub(), "req_pub")
	scanData(t, f.dir, []byte(b64e.EncodeToString(r.pub())), "req_pub (base64)")
}

func TestCreateRequestValidation(t *testing.T) {
	f := newFixture(t, defaultCfg)
	f.newRequest(t, "", nil) // no label is fine
	cases := []struct {
		over    map[string]any
		code    int
		errCode string
	}{
		{map[string]any{"expires_in": 59}, 400, "invalid_expiry"},
		{map[string]any{"expires_in": nil}, 400, "invalid_expiry"},
		{map[string]any{"respond_proof": nil}, 400, "bad_request"},
		{map[string]any{"respond_proof": b64e.EncodeToString(randBytes(31))}, 400, "bad_request"},
		{map[string]any{"label": "!!"}, 400, "invalid_meta"},
		{map[string]any{"label": b64e.EncodeToString([]byte{0x02, 0, 1, 2})}, 400, "invalid_meta"},
		{map[string]any{"label": envelope(65536 + 31)}, 413, "too_large"},
	}
	for _, c := range cases {
		priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
		proof, _ := env.RespondProof(priv.PublicKey().Bytes())
		body := map[string]any{"expires_in": 3600, "respond_proof": b64e.EncodeToString(proof[:])}
		for k, v := range c.over {
			if v == nil {
				delete(body, k)
			} else {
				body[k] = v
			}
		}
		code, out := f.req(t, "POST", "/api/requests", nil, body)
		if code != c.code || out["error"] != c.errCode {
			t.Errorf("%v: %d %v, want %d %s", c.over, code, out, c.code, c.errCode)
		}
	}
}

func TestResponseValidation(t *testing.T) {
	f := newFixture(t, defaultCfg)
	r := f.newRequest(t, "", nil)
	cases := []struct {
		over    map[string]any
		code    int
		errCode string
	}{
		{map[string]any{"eph_pub": nil}, 400, "bad_request"},
		{map[string]any{"eph_pub": b64e.EncodeToString(randBytes(33))}, 400, "bad_request"},
		{map[string]any{"meta": "!!"}, 400, "invalid_meta"},
		{map[string]any{"meta": envelope(65536 + 31)}, 413, "too_large"},
		{map[string]any{"verifier": "short"}, 400, "invalid_verifier"},
		{map[string]any{"file_size": 1}, 400, "bad_request"},
		{map[string]any{"file_size": env.StreamSize(100<<20) + 1}, 413, "too_large"},
	}
	for _, c := range cases {
		code, out := f.respond(t, r.id, newResponse(t, r, answer, c.over))
		if code != c.code || out["error"] != c.errCode {
			t.Errorf("%v: %d %v, want %d %s", c.over, code, out, c.code, c.errCode)
		}
	}
	if st := f.requestStatus(t, r); st["state"] != "open" {
		t.Fatalf("status = %v", st)
	}
}

// Burning destroys an unanswered or answered request; an opened one stays opened.
func TestBurnRequest(t *testing.T) {
	f := newFixture(t, defaultCfg)
	burn := func(r request) {
		t.Helper()
		code, out := f.req(t, "DELETE", "/api/requests/"+r.id, manage(r.manage), nil)
		wantCode(t, code, out, http.StatusNoContent, "")
	}

	answered := f.newRequest(t, "", nil)
	resp := newResponse(t, answered, answer, nil)
	f.respond(t, answered.id, resp)
	burn(answered)
	burn(answered) // idempotent
	if st := f.requestStatus(t, answered); st["state"] != "burned" {
		t.Fatalf("status = %v", st)
	}
	code, out := f.openRequest(t, answered, requesterKeys(t, answered, resp["eph_pub"]))
	wantCode(t, code, out, http.StatusNotFound, "not_found")

	opened := f.newRequest(t, "", nil)
	resp = newResponse(t, opened, answer, nil)
	f.respond(t, opened.id, resp)
	code, out = f.openRequest(t, opened, requesterKeys(t, opened, resp["eph_pub"]))
	wantCode(t, code, out, http.StatusOK, "")
	burn(opened)
	if st := f.requestStatus(t, opened); st["state"] != "opened" {
		t.Fatalf("status = %v", st)
	}
}

// R4.3 for requests: expiry clears the label, an opened request stays
// opened, and status is gone 24h after expiry.
func TestRequestExpiryAndTombstone(t *testing.T) {
	f := newFixture(t, defaultCfg)
	r := f.newRequest(t, "x", nil)
	opened := f.newRequest(t, "", nil)
	resp := newResponse(t, opened, answer, nil)
	f.respond(t, opened.id, resp)
	f.openRequest(t, opened, requesterKeys(t, opened, resp["eph_pub"]))

	f.clock.add(time.Hour)
	if st := f.requestStatus(t, r); st["state"] != "expired" {
		t.Fatalf("status at expiry = %v", st)
	}
	if _, err := f.st.Sweep(t.Context(), f.clock.now()); err != nil {
		t.Fatal(err)
	}
	if st := f.requestStatus(t, r); st["state"] != "expired" || st["label"] != nil {
		t.Fatalf("status after sweep = %v", st)
	}
	if st := f.requestStatus(t, opened); st["state"] != "opened" {
		t.Fatalf("opened status after sweep = %v", st)
	}
	f.clock.add(24 * time.Hour)
	if _, err := f.st.Sweep(t.Context(), f.clock.now()); err != nil {
		t.Fatal(err)
	}
	code, out := f.req(t, "GET", "/api/requests/"+r.id+"/status", manage(r.manage), nil)
	wantCode(t, code, out, http.StatusNotFound, "not_found")
}
