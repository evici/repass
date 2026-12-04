package api

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"repass/internal/store"
)

var b64e = base64.RawURLEncoding

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

type fixture struct {
	h     http.Handler
	st    *store.SQLite
	clock *clock
	dir   string // the store's data dir
}

var defaultCfg = Config{MaxTextBytes: 65536, MaxFileBytes: 100 << 20, AllowCustomExpiry: true, MaxExpiry: 30 * 24 * time.Hour}

func newFixture(t *testing.T, cfg Config) *fixture {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	return &fixture{h: New(st, cfg, c.now), st: st, clock: c, dir: dir}
}

func (f *fixture) do(t *testing.T, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var r io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		r = strings.NewReader(b)
	default:
		buf, _ := json.Marshal(b)
		r = bytes.NewReader(buf)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, httptest.NewRequest(method, path, r))
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s %s: body %q is not JSON: %v", method, path, rec.Body.String(), err)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("%s %s: Content-Type = %q", method, path, ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("%s %s: Cache-Control = %q", method, path, cc)
	}
	return rec.Code, out
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// envelope returns a well-formed-looking v1 meta envelope of n bytes, whose
// padded plaintext is n-30 bytes.
func envelope(n int) string {
	b := randBytes(n)
	b[0], b[1] = 0x01, 0x00
	return b64e.EncodeToString(b)
}

// pwEnvelope is a meta envelope whose flags mark it password-protected, so wrong
// verifiers count toward the R5.2 limit.
func pwEnvelope(n int) string {
	b := randBytes(n)
	b[0], b[1] = 0x01, 0x01
	return b64e.EncodeToString(b)
}

var (
	verifier    = b64e.EncodeToString(randBytes(32))
	keyVerifier = b64e.EncodeToString(randBytes(32))
)

func createBody(over map[string]any) map[string]any {
	body := map[string]any{"expires_in": 3600, "one_time": true, "meta": envelope(64), "verifier": verifier, "key_verifier": keyVerifier}
	for k, v := range over {
		if v == nil {
			delete(body, k)
		} else {
			body[k] = v
		}
	}
	return body
}

func (f *fixture) create(t *testing.T, over map[string]any) (string, map[string]any) {
	t.Helper()
	code, out := f.do(t, "POST", "/api/secrets", createBody(over))
	if code != http.StatusCreated {
		t.Fatalf("create = %d %v", code, out)
	}
	id, _ := out["id"].(string)
	return id, out
}

func (f *fixture) open(t *testing.T, id, v string) (int, map[string]any) {
	t.Helper()
	return f.openWith(t, id, keyVerifier, v)
}

func (f *fixture) openWith(t *testing.T, id, kv, v string) (int, map[string]any) {
	t.Helper()
	return f.do(t, "POST", "/api/secrets/"+id+"/open", map[string]any{"key_verifier": kv, "verifier": v})
}

func wantCode(t *testing.T, got int, out map[string]any, want int, wantErr string) {
	t.Helper()
	if got != want {
		t.Fatalf("status = %d %v, want %d", got, out, want)
	}
	if wantErr != "" && out["error"] != wantErr {
		t.Fatalf("error = %v, want %q", out["error"], wantErr)
	}
}

// R2.1: a created text secret opens to the same meta envelope.
func TestCreateAndOpenRoundTrip(t *testing.T) {
	f := newFixture(t, defaultCfg)
	meta := envelope(80)
	id, out := f.create(t, map[string]any{"meta": meta})
	if tok, _ := out["status_token"].(string); len(tok) != 43 {
		t.Fatalf("status_token = %v", out["status_token"])
	}
	if _, ok := out["upload_token"]; ok {
		t.Fatalf("text secret got upload_token: %v", out)
	}
	code, got := f.open(t, id, verifier)
	wantCode(t, code, got, http.StatusOK, "")
	if got["meta"] != meta || got["one_time"] != true {
		t.Fatalf("open = %v", got)
	}
	if _, ok := got["download_token"]; ok {
		t.Fatalf("text secret got download_token: %v", got)
	}
}

// R2.2: --max-text-bytes bounds the padded plaintext (envelope minus 30
// bytes of version, flags, nonce and tag). Over it is 413 and nothing is stored.
func TestOversizeMetaIs413(t *testing.T) {
	for _, max := range []int{256, 65536} {
		f := newFixture(t, Config{MaxTextBytes: max, AllowCustomExpiry: true, MaxExpiry: time.Hour})
		code, out := f.do(t, "POST", "/api/secrets", createBody(map[string]any{"meta": envelope(max + 31)}))
		wantCode(t, code, out, http.StatusRequestEntityTooLarge, "too_large")
		if ids, err := f.st.Sweep(t.Context(), f.clock.now().Add(48*time.Hour)); err != nil || len(ids) != 0 {
			t.Fatalf("something was stored: %v %v", ids, err)
		}
		code, out = f.do(t, "POST", "/api/secrets", createBody(map[string]any{"meta": envelope(max + 30)}))
		wantCode(t, code, out, http.StatusCreated, "")
	}
}

// A request body far beyond any valid envelope is 413, including when the
// excess is trailing whitespace after the JSON object.
func TestHugeBodyIs413(t *testing.T) {
	f := newFixture(t, Config{MaxTextBytes: 256, AllowCustomExpiry: true, MaxExpiry: time.Hour})
	code, out := f.do(t, "POST", "/api/secrets", createBody(map[string]any{"pad": strings.Repeat("x", 1<<20)}))
	wantCode(t, code, out, http.StatusRequestEntityTooLarge, "too_large")
	body, _ := json.Marshal(createBody(nil))
	code, out = f.do(t, "POST", "/api/secrets", string(body)+strings.Repeat(" ", 1<<20))
	wantCode(t, code, out, http.StatusRequestEntityTooLarge, "too_large")
}

// R2.3: malformed input is 400.
func TestMalformedCreateIs400(t *testing.T) {
	bad := envelope(64)
	raw, _ := b64e.DecodeString(bad)
	raw[0] = 0x02
	badFlags, _ := b64e.DecodeString(envelope(64))
	badFlags[1] = 0x02
	cases := map[string]struct {
		body any
		err  string
	}{
		"not json":          {"{", "bad_request"},
		"bad version":       {createBody(map[string]any{"meta": b64e.EncodeToString(raw)}), "invalid_meta"},
		"too short":         {createBody(map[string]any{"meta": envelope(29)}), "invalid_meta"},
		"unknown flags":     {createBody(map[string]any{"meta": b64e.EncodeToString(badFlags)}), "invalid_meta"},
		"bad key verifier":  {createBody(map[string]any{"key_verifier": b64e.EncodeToString(randBytes(31))}), "invalid_verifier"},
		"no key verifier":   {createBody(map[string]any{"key_verifier": nil}), "invalid_verifier"},
		"padded base64":     {createBody(map[string]any{"meta": base64.URLEncoding.EncodeToString(randBytes(40))}), "invalid_meta"},
		"std base64":        {createBody(map[string]any{"meta": "+/" + envelope(64)[2:]}), "invalid_meta"},
		"missing meta":      {createBody(map[string]any{"meta": nil}), "invalid_meta"},
		"short verifier":    {createBody(map[string]any{"verifier": b64e.EncodeToString(randBytes(31))}), "invalid_verifier"},
		"long verifier":     {createBody(map[string]any{"verifier": b64e.EncodeToString(randBytes(33))}), "invalid_verifier"},
		"missing verifier":  {createBody(map[string]any{"verifier": nil}), "invalid_verifier"},
		"missing expiry":    {createBody(map[string]any{"expires_in": nil}), "invalid_expiry"},
		"trailing garbage":  {`{"expires_in":3600,"meta":"` + envelope(64) + `","verifier":"` + verifier + `"} x`, "bad_request"},
		"wrong type expiry": {createBody(map[string]any{"expires_in": "1h"}), "bad_request"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, defaultCfg)
			code, out := f.do(t, "POST", "/api/secrets", c.body)
			wantCode(t, code, out, http.StatusBadRequest, c.err)
		})
	}
}

// R4.1: presets always; custom 60s..max only when allowed.
func TestExpiryRange(t *testing.T) {
	cases := []struct {
		cfg  Config
		secs int
		ok   bool
	}{
		{defaultCfg, 3600, true},
		{defaultCfg, 86400, true},
		{defaultCfg, 604800, true},
		{defaultCfg, 60, true},
		{defaultCfg, 59, false},
		{defaultCfg, 0, false},
		{defaultCfg, -3600, false},
		{defaultCfg, 30 * 86400, true},
		{defaultCfg, 30*86400 + 1, false},
		{Config{MaxTextBytes: 65536, AllowCustomExpiry: false, MaxExpiry: 30 * 24 * time.Hour}, 7200, false},
		{Config{MaxTextBytes: 65536, AllowCustomExpiry: false, MaxExpiry: 30 * 24 * time.Hour}, 86400, true},
	}
	for _, c := range cases {
		f := newFixture(t, c.cfg)
		code, out := f.do(t, "POST", "/api/secrets", createBody(map[string]any{"expires_in": c.secs}))
		if c.ok {
			wantCode(t, code, out, http.StatusCreated, "")
		} else {
			wantCode(t, code, out, http.StatusBadRequest, "invalid_expiry")
		}
	}
}

// R3.1: one-time is the default; the second open is 404.
func TestOneTimeIsDefaultAndSecondOpenIs404(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, _ := f.create(t, map[string]any{"one_time": nil})
	code, out := f.open(t, id, verifier)
	wantCode(t, code, out, http.StatusOK, "")
	if out["one_time"] != true {
		t.Fatalf("one_time = %v", out["one_time"])
	}
	code, out = f.open(t, id, verifier)
	wantCode(t, code, out, http.StatusNotFound, "not_found")
}

// R3.2: until-expiry secrets open repeatedly.
func TestReusableOpensRepeatedly(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, created := f.create(t, map[string]any{"one_time": false})
	for i := 0; i < 3; i++ {
		code, out := f.open(t, id, verifier)
		wantCode(t, code, out, http.StatusOK, "")
		if out["one_time"] != false {
			t.Fatalf("one_time = %v", out["one_time"])
		}
	}
	st, err := f.st.Status(t.Context(), id, created["status_token"].(string), f.clock.now())
	if err != nil || st.OpenCount != 3 {
		t.Fatalf("status = %+v %v, want open_count 3", st, err)
	}
}

// R3.4 and R4.2: unknown, consumed, burned, expired (at exactly expires_at,
// and after a sweep) all give the same 404, also with wrong verifiers.
func TestNotFoundBodiesIdentical(t *testing.T) {
	f := newFixture(t, defaultCfg)
	bodies := map[string]string{}
	record := func(name, id string) {
		for _, kv := range []string{keyVerifier, verifier} {
			rec := httptest.NewRecorder()
			buf, _ := json.Marshal(map[string]any{"key_verifier": kv, "verifier": verifier})
			f.h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/secrets/"+id+"/open", bytes.NewReader(buf)))
			if rec.Code != http.StatusNotFound {
				t.Fatalf("%s: status %d %s", name, rec.Code, rec.Body)
			}
			bodies[name+"/"+kv] = rec.Body.String()
		}
	}
	record("unknown", "AAAAAAAAAAAAAAAAAAAAAA")

	consumed, _ := f.create(t, nil)
	code, out := f.open(t, consumed, verifier)
	wantCode(t, code, out, http.StatusOK, "")
	record("consumed", consumed)

	burned, out := f.create(t, nil)
	if _, _, err := f.st.Burn(t.Context(), burned, out["status_token"].(string), f.clock.now()); err != nil {
		t.Fatal(err)
	}
	record("burned", burned)

	expired, _ := f.create(t, nil)
	swept, _ := f.create(t, map[string]any{"expires_in": 60})
	f.clock.add(time.Hour) // exactly expires_at of "expired"
	record("expired", expired)
	if ids, err := f.st.Sweep(t.Context(), f.clock.now()); err != nil || len(ids) != 2 {
		t.Fatalf("sweep = %v %v", ids, err)
	}
	record("swept", swept)

	for name, b := range bodies {
		if b != bodies["unknown/"+keyVerifier] {
			t.Fatalf("%s body %q differs from unknown %q", name, b, bodies["unknown/"+keyVerifier])
		}
	}
}

// R3.3 over HTTP: concurrent opens of a one-time secret, exactly one 200.
func TestConcurrentOpenExactlyOneWins(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, _ := f.create(t, nil)
	codes := make(chan int, 20)
	var wg sync.WaitGroup
	for i := 0; i < cap(codes); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, _ := f.open(t, id, verifier)
			codes <- code
		}()
	}
	wg.Wait()
	close(codes)
	ok := 0
	for c := range codes {
		switch c {
		case http.StatusOK:
			ok++
		case http.StatusNotFound:
		default:
			t.Fatalf("unexpected status %d", c)
		}
	}
	if ok != 1 {
		t.Fatalf("%d opens succeeded, want 1", ok)
	}
}

// R6.2: a wrong key is 403 wrong_key, is not counted, and consumes nothing.
func TestWrongKeyIs403AndNotCounted(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, _ := f.create(t, nil)
	for i := 0; i < 2*store.MaxFailedAttempts; i++ {
		code, out := f.openWith(t, id, b64e.EncodeToString(randBytes(32)), verifier)
		wantCode(t, code, out, http.StatusForbidden, "wrong_key")
	}
	code, out := f.open(t, id, verifier)
	wantCode(t, code, out, http.StatusOK, "")
}

// A secret without a password has no password to get wrong: a bad verifier is
// 403 wrong_key and is not counted, so a key holder cannot burn it for others.
func TestWrongVerifierWithoutPasswordIsWrongKey(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, created := f.create(t, map[string]any{"one_time": false})
	for range store.MaxFailedAttempts {
		code, out := f.open(t, id, b64e.EncodeToString(randBytes(32)))
		wantCode(t, code, out, http.StatusForbidden, "wrong_key")
	}
	if st := f.status(t, id, created["status_token"].(string)); st["state"] != "available" || st["failed_attempts"] != 0.0 {
		t.Errorf("status = %v", st)
	}
}

// R5.2: a wrong password is 403 wrong_password and consumes nothing, but the
// 10th burns the secret.
func TestWrongPasswordIs403AndLimited(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, _ := f.create(t, map[string]any{"meta": pwEnvelope(64)})
	code, out := f.open(t, id, b64e.EncodeToString(randBytes(32)))
	wantCode(t, code, out, http.StatusForbidden, "wrong_password")
	code, out = f.open(t, id, verifier)
	wantCode(t, code, out, http.StatusOK, "")

	id, _ = f.create(t, map[string]any{"meta": pwEnvelope(64)})
	for i := 0; i < store.MaxFailedAttempts; i++ {
		code, out := f.open(t, id, b64e.EncodeToString(randBytes(32)))
		wantCode(t, code, out, http.StatusForbidden, "wrong_password")
	}
	code, out = f.open(t, id, verifier)
	wantCode(t, code, out, http.StatusNotFound, "not_found")
}

func TestMalformedOpenIs400(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, _ := f.create(t, nil)
	code, out := f.open(t, id, b64e.EncodeToString(randBytes(16)))
	wantCode(t, code, out, http.StatusBadRequest, "invalid_verifier")
	code, out = f.openWith(t, id, "", verifier)
	wantCode(t, code, out, http.StatusBadRequest, "invalid_verifier")
	code, out = f.do(t, "POST", "/api/secrets/"+id+"/open", "nope")
	wantCode(t, code, out, http.StatusBadRequest, "bad_request")
	code, out = f.open(t, id, verifier)
	wantCode(t, code, out, http.StatusOK, "")
}

func TestConfig(t *testing.T) {
	f := newFixture(t, Config{MaxTextBytes: 1234, MaxFileBytes: 5000, AllowCustomExpiry: false, MaxExpiry: 48 * time.Hour})
	code, out := f.do(t, "GET", "/api/config", nil)
	wantCode(t, code, out, http.StatusOK, "")
	want := map[string]any{
		"max_text_bytes":      float64(1234),
		"max_file_bytes":      float64(5000),
		"expiry_presets":      []any{float64(3600), float64(86400), float64(604800)},
		"allow_custom_expiry": false,
		"min_expiry":          float64(60),
		"max_expiry":          float64(48 * 3600),
		"auth":                map[string]any{"required": false, "login": false, "user": nil, "notify": false},
	}
	gotJSON, _ := json.Marshal(out)
	wantJSON, _ := json.Marshal(want)
	if !bytes.Equal(gotJSON, wantJSON) {
		t.Fatalf("config = %s, want %s", gotJSON, wantJSON)
	}
}

func TestUnknownAPIRouteIsJSON404(t *testing.T) {
	f := newFixture(t, defaultCfg)
	code, out := f.do(t, "GET", "/api/nope", nil)
	wantCode(t, code, out, http.StatusNotFound, "not_found")
	for _, path := range []string{"/api/secrets", "/api/secrets/x/open", "/api/secrets/x/nope"} {
		code, out = f.do(t, "GET", path, nil)
		wantCode(t, code, out, http.StatusNotFound, "not_found")
	}
}

// withToken sends method path with an X-Status-Token header (omitted when
// token is ""). It returns the code, the raw body, and the decoded JSON body
// (nil when empty).
func (f *fixture) withToken(t *testing.T, method, path, token string) (int, string, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if token != "" {
		req.Header.Set("X-Status-Token", token)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("%s %s: Cache-Control = %q", method, path, cc)
	}
	var out map[string]any
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s %s: body %q is not JSON: %v", method, path, rec.Body.String(), err)
		}
	}
	return rec.Code, rec.Body.String(), out
}

func (f *fixture) status(t *testing.T, id, token string) map[string]any {
	t.Helper()
	code, _, out := f.withToken(t, "GET", "/api/secrets/"+id+"/status", token)
	if code != http.StatusOK {
		t.Fatalf("status = %d %v", code, out)
	}
	return out
}

// R9.1: status shows the state, created, expiry, and opened times, and the open count.
func TestStatusReportsOpens(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, created := f.create(t, map[string]any{"one_time": false, "meta": pwEnvelope(64)})
	tok := created["status_token"].(string)
	t0 := f.clock.now()

	st := f.status(t, id, tok)
	want := map[string]any{
		"state": "available", "created_at": t0.UTC().Format(time.RFC3339), "expires_at": t0.Add(time.Hour).UTC().Format(time.RFC3339),
		"opened_at": nil, "open_count": 0.0, "one_time": false, "has_file": false, "failed_attempts": 0.0,
	}
	for k, v := range want {
		if got, ok := st[k]; !ok || got != v {
			t.Errorf("status[%q] = %v (present %v), want %v", k, got, ok, v)
		}
	}
	if _, ok := st["burn_reason"]; ok {
		t.Errorf("burn_reason present before burn: %v", st)
	}

	f.clock.add(time.Minute)
	f.open(t, id, verifier)
	f.open(t, id, b64e.EncodeToString(randBytes(32))) // wrong password
	st = f.status(t, id, tok)
	if st["opened_at"] != t0.Add(time.Minute).UTC().Format(time.RFC3339) || st["open_count"] != 1.0 || st["failed_attempts"] != 1.0 {
		t.Errorf("after open: %v", st)
	}
}

func TestStatusOneTimeOpened(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, created := f.create(t, nil)
	f.open(t, id, verifier)
	if st := f.status(t, id, created["status_token"].(string)); st["state"] != "opened" || st["one_time"] != true {
		t.Errorf("status = %v", st)
	}
}

// R4.2 over HTTP: after expires_at, status reports expired.
func TestStatusExpired(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, created := f.create(t, nil)
	f.clock.add(time.Hour)
	if st := f.status(t, id, created["status_token"].(string)); st["state"] != "expired" {
		t.Errorf("status = %v", st)
	}
}

// R9.2: burn removes the payload; open then returns 404 and status reports burned.
func TestBurn(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, created := f.create(t, nil)
	tok := created["status_token"].(string)
	code, body, _ := f.withToken(t, "DELETE", "/api/secrets/"+id, tok)
	if code != http.StatusNoContent || body != "" {
		t.Fatalf("burn = %d %q", code, body)
	}
	code, out := f.open(t, id, verifier)
	wantCode(t, code, out, http.StatusNotFound, "not_found")
	if st := f.status(t, id, tok); st["state"] != "burned" || st["burn_reason"] != "creator" {
		t.Errorf("status = %v", st)
	}
}

func TestBurnAfterTooManyWrongPasswords(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, created := f.create(t, map[string]any{"meta": pwEnvelope(64)})
	for range store.MaxFailedAttempts {
		f.open(t, id, b64e.EncodeToString(randBytes(32)))
	}
	st := f.status(t, id, created["status_token"].(string))
	if st["state"] != "burned" || st["burn_reason"] != "attempts" || st["failed_attempts"] != float64(store.MaxFailedAttempts) {
		t.Errorf("status = %v", st)
	}
}

// Burn is idempotent: a valid token always gets 204, and a secret that has
// already been opened stays opened.
func TestBurnOpenedIsNoContent(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, created := f.create(t, nil)
	tok := created["status_token"].(string)
	f.open(t, id, verifier)
	for range 2 {
		if code, body, _ := f.withToken(t, "DELETE", "/api/secrets/"+id, tok); code != http.StatusNoContent {
			t.Fatalf("burn = %d %q", code, body)
		}
	}
	if st := f.status(t, id, tok); st["state"] != "opened" {
		t.Errorf("status = %v", st)
	}
}

// R9.3: a wrong or missing status token returns the same 404 as an unknown id,
// and a rejected burn leaves the secret openable.
func TestStatusTokenRequired(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, created := f.create(t, nil)
	tok := created["status_token"].(string)
	last := "A"
	if strings.HasSuffix(tok, "A") {
		last = "B"
	}
	_, unknown, _ := f.withToken(t, "GET", "/api/secrets/AAAAAAAAAAAAAAAAAAAAAA/status", tok)
	for _, method := range []string{"GET", "DELETE"} {
		path := "/api/secrets/" + id
		if method == "GET" {
			path += "/status"
		}
		for _, bad := range []string{"", "bogus", tok[:len(tok)-1] + last} {
			code, body, out := f.withToken(t, method, path, bad)
			wantCode(t, code, out, http.StatusNotFound, "not_found")
			if body != unknown {
				t.Errorf("%s with token %q: body %q differs from unknown-id body %q", method, bad, body, unknown)
			}
		}
	}
	code, out := f.open(t, id, verifier)
	wantCode(t, code, out, http.StatusOK, "")
}

// Burning a secret that expired but hasn't been swept leaves it expired.
func TestBurnExpiredIsNoContent(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, created := f.create(t, nil)
	tok := created["status_token"].(string)
	f.clock.add(time.Hour)
	if code, body, _ := f.withToken(t, "DELETE", "/api/secrets/"+id, tok); code != http.StatusNoContent {
		t.Fatalf("burn = %d %q", code, body)
	}
	if st := f.status(t, id, tok); st["state"] != "expired" || st["burn_reason"] != nil {
		t.Errorf("status = %v", st)
	}
}

// A creator's burn after the password limit burned it keeps the original reason.
func TestBurnKeepsAttemptsReason(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, created := f.create(t, map[string]any{"meta": pwEnvelope(64)})
	tok := created["status_token"].(string)
	for range store.MaxFailedAttempts {
		f.open(t, id, b64e.EncodeToString(randBytes(32)))
	}
	f.withToken(t, "DELETE", "/api/secrets/"+id, tok)
	if st := f.status(t, id, tok); st["burn_reason"] != "attempts" {
		t.Errorf("status = %v", st)
	}
}
