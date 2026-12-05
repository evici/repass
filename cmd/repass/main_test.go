package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"repass/internal/api"
	"repass/internal/store"
)

func init() { retryDelay = 0 }

// newServer runs the real API over a temp store. wrap, if set, wraps the handler.
func newServer(t *testing.T, wrap func(http.Handler) http.Handler) *httptest.Server {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	var h http.Handler = api.New(st, api.Config{
		MaxTextBytes: 65536, MaxFileBytes: 100 << 20, AllowCustomExpiry: true, MaxExpiry: 30 * 24 * time.Hour,
	}, time.Now)
	if wrap != nil {
		h = wrap(h)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

type result struct {
	stdout, stderr string
	code           int
}

// cli runs the command with stdin, answering password prompts in order.
func cli(t *testing.T, srv *httptest.Server, stdin string, passwords []string, envs map[string]string, args ...string) result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	e := &env{
		stdin:  strings.NewReader(stdin),
		stdout: &stdout,
		stderr: &stderr,
		getenv: func(k string) string {
			if k == "REPASS_URL" {
				return srv.URL
			}
			return envs[k]
		},
		prompt: func(string) (string, error) {
			if len(passwords) == 0 {
				t.Fatal("unexpected password prompt")
			}
			p := passwords[0]
			passwords = passwords[1:]
			return p, nil
		},
		client: srv.Client(),
	}
	code := run(context.Background(), args, e)
	return result{stdout.String(), stderr.String(), code}
}

func ok(t *testing.T, r result) result {
	t.Helper()
	if r.code != 0 {
		t.Fatalf("exit %d, stderr: %s", r.code, r.stderr)
	}
	return r
}

func fails(t *testing.T, r result, want string) {
	t.Helper()
	if r.code == 0 || !strings.Contains(r.stderr, want) {
		t.Fatalf("exit %d, stderr %q; want failure containing %q", r.code, r.stderr, want)
	}
}

func lines(s string) []string { return strings.Split(strings.TrimRight(s, "\n"), "\n") }

// R15.1/R15.2: text from stdin round-trips; one-time by default.
func TestTextRoundTrip(t *testing.T) {
	srv := newServer(t, nil)
	sent := ok(t, cli(t, srv, "hunter2\n", nil, nil, "send"))
	link := lines(sent.stdout)[0]
	if !strings.HasPrefix(link, srv.URL+"/s/") || !strings.Contains(link, "#") {
		t.Fatalf("link = %q", link)
	}
	if !strings.Contains(sent.stderr, srv.URL+"/status/") {
		t.Fatalf("no status link in stderr: %q", sent.stderr)
	}
	got := ok(t, cli(t, srv, "", nil, nil, "get", link))
	if got.stdout != "hunter2\n" {
		t.Fatalf("got %q", got.stdout)
	}
	fails(t, cli(t, srv, "", nil, nil, "get", link), "not found")
}

func TestKeepAllowsRepeatedGets(t *testing.T) {
	srv := newServer(t, nil)
	link := lines(ok(t, cli(t, srv, "again", nil, nil, "send", "--keep", "--expiry", "1h")).stdout)[0]
	for range 2 {
		if got := ok(t, cli(t, srv, "", nil, nil, "get", link)); got.stdout != "again" {
			t.Fatalf("got %q", got.stdout)
		}
	}
}

// R5 through the CLI: passwords are NFC-normalised, and a wrong one doesn't consume the secret.
func TestPassword(t *testing.T) {
	srv := newServer(t, nil)
	fails(t, cli(t, srv, "x", []string{"a", "b"}, nil, "send", "--password"), "passwords don't match")
	link := lines(ok(t, cli(t, srv, "behind a password", []string{"caf\u00e9", "caf\u00e9"}, nil, "send", "--password")).stdout)[0]
	fails(t, cli(t, srv, "", []string{"wrong"}, nil, "get", link), "wrong password")
	got := ok(t, cli(t, srv, "", []string{"cafe\u0301"}, nil, "get", link)) // NFD input
	if got.stdout != "behind a password" {
		t.Fatalf("got %q", got.stdout)
	}
}

// R6 through the CLI: the key is printed separately and given with --key.
func TestSplit(t *testing.T) {
	srv := newServer(t, nil)
	out := lines(ok(t, cli(t, srv, "split", nil, nil, "send", "--split")).stdout)
	if len(out) != 2 || strings.Contains(out[0], "#") || len(out[1]) != 44 {
		t.Fatalf("split output = %q", out)
	}
	fails(t, cli(t, srv, "", nil, nil, "get", out[0]), "--key")
	other := lines(ok(t, cli(t, srv, "other", nil, nil, "send", "--split")).stdout)[1]
	fails(t, cli(t, srv, "", nil, nil, "get", "--key", other, out[0]), "wrong key")
	if got := ok(t, cli(t, srv, "", nil, nil, "get", "--key", out[1], out[0])); got.stdout != "split" {
		t.Fatalf("got %q", got.stdout)
	}
}

func writeRandom(t *testing.T, path string, n int) []byte {
	t.Helper()
	data := make([]byte, n)
	rand.Read(data)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return data
}

// R8.1 through the CLI: files of several parts and of 0 bytes round-trip
// byte-identically under their own name.
func TestFileRoundTrip(t *testing.T) {
	srv := newServer(t, nil)
	src := t.TempDir()
	for name, n := range map[string]int{"big.bin": 5<<20 + 123, "empty.txt": 0} {
		data := writeRandom(t, filepath.Join(src, name), n)
		link := lines(ok(t, cli(t, srv, "", nil, nil, "send", filepath.Join(src, name))).stdout)[0]
		dst := t.TempDir()
		t.Chdir(dst)
		ok(t, cli(t, srv, "", nil, nil, "get", link))
		got, err := os.ReadFile(filepath.Join(dst, name))
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%s: %d bytes, %v", name, len(got), err)
		}
	}
}

func TestGetOutputPath(t *testing.T) {
	srv := newServer(t, nil)
	src := t.TempDir()
	data := writeRandom(t, filepath.Join(src, "a.bin"), 1000)
	link := lines(ok(t, cli(t, srv, "", nil, nil, "send", "--keep", filepath.Join(src, "a.bin"))).stdout)[0]
	out := filepath.Join(t.TempDir(), "renamed")
	ok(t, cli(t, srv, "", nil, nil, "get", "-o", out, link))
	if got, _ := os.ReadFile(out); !bytes.Equal(got, data) {
		t.Fatal("-o PATH: wrong bytes")
	}
	if got := ok(t, cli(t, srv, "", nil, nil, "get", "-o", "-", link)); got.stdout != string(data) {
		t.Fatal("-o -: wrong bytes")
	}
	text := lines(ok(t, cli(t, srv, "note to file", nil, nil, "send")).stdout)[0]
	ok(t, cli(t, srv, "", nil, nil, "get", "-o", out, text))
	if got, _ := os.ReadFile(out); string(got) != "note to file" {
		t.Fatalf("text -o = %q", got)
	}
}

// Without -o, an existing file is never overwritten.
func TestGetRefusesToOverwrite(t *testing.T) {
	srv := newServer(t, nil)
	src := t.TempDir()
	writeRandom(t, filepath.Join(src, "report.pdf"), 100)
	link := lines(ok(t, cli(t, srv, "", nil, nil, "send", filepath.Join(src, "report.pdf"))).stdout)[0]
	dst := t.TempDir()
	t.Chdir(dst)
	os.WriteFile("report.pdf", []byte("mine"), 0o600)
	fails(t, cli(t, srv, "", nil, nil, "get", link), "already exists")
	if got, _ := os.ReadFile("report.pdf"); string(got) != "mine" {
		t.Fatal("existing file was changed")
	}
}

func TestPrintable(t *testing.T) {
	for in, want := range map[string]string{
		"plain ąč text\n\ttabbed": "plain ąč text\n\ttabbed",
		"a\x1b[2Jb":               `a\x1b[2Jb`,
		"a\rb\x07":                `a\rb\a`,
		"a\u009bb":                `a\u009bb`,
	} {
		if got := printable(in); got != want {
			t.Errorf("printable(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSafeName(t *testing.T) {
	for name, want := range map[string]string{
		"report.pdf": "report.pdf", "../../etc/passwd": "", "a/b": "", `a\b`: "", "..": "", ".": "", "": "",
		"my report (v2).pdf": "my report (v2).pdf", "ataskaita-ąč.txt": "ataskaita-ąč.txt",
		".npmrc": "", ".envrc": "", "a\x1b[2Jb": "", "a\nb": "", "a\u0085b": "", "a\u202eb": "",
		"C:evil": "", "a.txt:stream": "", "NUL": "", "con.txt": "", "LPT1": "", "com9.log": "", "a.": "", "a ": "",
	} {
		if got := safeName(name); got != want {
			t.Errorf("safeName(%q) = %q, want %q", name, got, want)
		}
	}
}

// R8.6: a tampered download fails and leaves no output file, not even a temp one.
func TestTamperedDownloadLeavesNoFile(t *testing.T) {
	srv := newServer(t, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || !strings.HasSuffix(r.URL.Path, "/file") {
				h.ServeHTTP(w, r)
				return
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			body := rec.Body.Bytes()
			body[8+65552+10] ^= 1 // inside the second sealed chunk
			w.WriteHeader(rec.Code)
			w.Write(body)
		})
	})
	src := t.TempDir()
	writeRandom(t, filepath.Join(src, "f.bin"), 200_000)
	link := lines(ok(t, cli(t, srv, "", nil, nil, "send", filepath.Join(src, "f.bin"))).stdout)[0]
	dst := t.TempDir()
	fails(t, cli(t, srv, "", nil, nil, "get", "-o", filepath.Join(dst, "out.bin"), link), "decrypt")
	if entries, _ := os.ReadDir(dst); len(entries) != 0 {
		t.Fatalf("left %v", entries)
	}
}

// recorder wraps the API, recording request lines and optionally faking responses.
type recorder struct {
	mu   sync.Mutex
	seen []string
	auth []string // Authorization on POST /api/secrets
	fake func(n int, w http.ResponseWriter, r *http.Request, h http.Handler) bool
}

func (rc *recorder) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc.mu.Lock()
		rc.seen = append(rc.seen, r.Method+" "+r.URL.Path)
		n := len(rc.seen)
		if r.Method == "POST" && r.URL.Path == "/api/secrets" {
			rc.auth = append(rc.auth, r.Header.Get("Authorization"))
		}
		rc.mu.Unlock()
		if rc.fake == nil || !rc.fake(n, w, r, h) {
			h.ServeHTTP(w, r)
		}
	})
}

// R15.3: REPASS_TOKEN goes as a bearer token on create.
func TestTokenSentOnCreate(t *testing.T) {
	rc := &recorder{}
	srv := newServer(t, rc.wrap)
	ok(t, cli(t, srv, "x", nil, map[string]string{"REPASS_TOKEN": "ci:s3cret"}, "send"))
	ok(t, cli(t, srv, "x", nil, nil, "send"))
	if len(rc.auth) != 2 || rc.auth[0] != "Bearer ci:s3cret" || rc.auth[1] != "" {
		t.Fatalf("Authorization = %q", rc.auth)
	}
}

// A 401 on create explains REPASS_TOKEN.
func TestCreateAuthErrors(t *testing.T) {
	for code, want := range map[string]string{
		"auth_required": "this server needs an API token: set REPASS_TOKEN",
		"invalid_token": "the server rejected REPASS_TOKEN",
	} {
		srv := newServer(t, func(http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusUnauthorized)
				w.Write([]byte(`{"error":"` + code + `"}`))
			})
		})
		r := cli(t, srv, "x", nil, nil, "send")
		if r.code == 0 || !strings.Contains(r.stderr, want) {
			t.Fatalf("%s: exit %d, stderr %q", code, r.code, r.stderr)
		}
	}
}

// A part whose response was lost is retried; the 409 that follows means it landed.
// A transient 503 is retried too.
func TestUploadRetries(t *testing.T) {
	rc := &recorder{}
	rc.fake = func(n int, w http.ResponseWriter, r *http.Request, h http.Handler) bool {
		switch {
		case r.Method == "PUT" && strings.HasSuffix(r.URL.Path, "/file/0") && !rc.sawTwice(r):
			h.ServeHTTP(httptest.NewRecorder(), r) // stored, but the response is lost
			w.WriteHeader(http.StatusBadGateway)
			return true
		case r.Method == "PUT" && strings.HasSuffix(r.URL.Path, "/file/1") && !rc.sawTwice(r):
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		}
		return false
	}
	srv := newServer(t, rc.wrap)
	src := t.TempDir()
	data := writeRandom(t, filepath.Join(src, "f.bin"), 5<<20)
	link := lines(ok(t, cli(t, srv, "", nil, nil, "send", filepath.Join(src, "f.bin"))).stdout)[0]
	got := ok(t, cli(t, srv, "", nil, nil, "get", "-o", "-", link))
	if got.stdout != string(data) {
		t.Fatal("wrong bytes after retries")
	}
}

// A server that stops responding fails the command instead of hanging it.
func TestHungServerTimesOut(t *testing.T) {
	defer func(d time.Duration) { stallTimeout = d }(stallTimeout)
	stallTimeout = 50 * time.Millisecond
	release := make(chan struct{})
	rc := &recorder{}
	rc.fake = func(_ int, _ http.ResponseWriter, r *http.Request, _ http.Handler) bool {
		select {
		case <-r.Context().Done():
		case <-release:
		}
		return true
	}
	srv := newServer(t, rc.wrap)
	defer close(release)
	done := make(chan result, 1)
	go func() { done <- cli(t, srv, "x", nil, nil, "send") }()
	select {
	case r := <-done:
		fails(t, r, "stopped responding")
	case <-time.After(10 * time.Second):
		t.Fatal("send hung")
	}
}

// A download that stalls midway fails instead of hanging, and leaves no file.
func TestStalledDownloadTimesOut(t *testing.T) {
	defer func(d time.Duration) { stallTimeout = d }(stallTimeout)
	release := make(chan struct{})
	defer close(release)
	srv := newServer(t, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || !strings.HasSuffix(r.URL.Path, "/file") {
				h.ServeHTTP(w, r)
				return
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			w.WriteHeader(rec.Code)
			w.Write(rec.Body.Bytes()[:100_000]) // part of the stream, then silence
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-release:
			}
		})
	})
	src := t.TempDir()
	writeRandom(t, filepath.Join(src, "f.bin"), 200_000)
	link := lines(ok(t, cli(t, srv, "", nil, nil, "send", filepath.Join(src, "f.bin"))).stdout)[0]
	stallTimeout = 50 * time.Millisecond
	dst := t.TempDir()
	done := make(chan result, 1)
	go func() { done <- cli(t, srv, "", nil, nil, "get", "-o", filepath.Join(dst, "out.bin"), link) }()
	select {
	case r := <-done:
		fails(t, r, "stopped responding")
	case <-time.After(10 * time.Second):
		t.Fatal("get hung")
	}
	if entries, _ := os.ReadDir(dst); len(entries) != 0 {
		t.Fatalf("left %v", entries)
	}
}

// sawTwice reports whether r's request line was seen more than once.
func (rc *recorder) sawTwice(r *http.Request) bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	n := 0
	for _, s := range rc.seen {
		if s == r.Method+" "+r.URL.Path {
			n++
		}
	}
	return n > 1
}

// A failed upload gives up after 3 retries and burns the pending secret.
func TestFailedUploadBurns(t *testing.T) {
	rc := &recorder{}
	rc.fake = func(_ int, w http.ResponseWriter, r *http.Request, _ http.Handler) bool {
		if r.Method == "PUT" {
			w.WriteHeader(http.StatusInternalServerError)
			return true
		}
		return false
	}
	srv := newServer(t, rc.wrap)
	src := t.TempDir()
	writeRandom(t, filepath.Join(src, "f.bin"), 10)
	fails(t, cli(t, srv, "", nil, nil, "send", filepath.Join(src, "f.bin")), "upload")
	puts, deletes := 0, 0
	for _, s := range rc.seen {
		puts += strings.Count(s, "PUT ")
		deletes += strings.Count(s, "DELETE ")
	}
	if puts != 4 || deletes != 1 {
		t.Fatalf("requests = %q", rc.seen)
	}
}

func TestParseExpiry(t *testing.T) {
	for in, want := range map[string]int64{"1h": 3600, "1d": 86400, "1w": 604800, "90m": 5400, "30d": 2592000} {
		if got, err := parseExpiry(in); err != nil || got != want {
			t.Errorf("parseExpiry(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "0s", "-1h", "1.5s", "d", "1x", "-2d"} {
		if _, err := parseExpiry(in); err == nil {
			t.Errorf("parseExpiry(%q) accepted", in)
		}
	}
}

func TestUsageErrors(t *testing.T) {
	srv := newServer(t, nil)
	fails(t, cli(t, srv, "", nil, nil), "Usage:")
	fails(t, cli(t, srv, "", nil, nil, "send"), "nothing to send")
	fails(t, cli(t, srv, "", nil, nil, "get", srv.URL+"/status/abc#x"), "not a secret link")
	fails(t, cli(t, srv, "", nil, nil, "get", "%zz"), "not a secret link")
	r := cli(t, srv, "x", nil, nil, "send", "--expiry", "2y")
	fails(t, r, "expiry")
}
