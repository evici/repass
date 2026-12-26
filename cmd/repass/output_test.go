package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"repass/internal/envelope"
)

const marker = "SYNTHETIC-PRIVACY-MARKER"

// cliWith is cli with changes to the environment, such as a failing stdout.
func cliWith(t *testing.T, srv *httptest.Server, stdin string, change func(*env), args ...string) result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	e := &env{
		stdin: strings.NewReader(stdin), stdout: &stdout, stderr: &stderr,
		getenv: func(k string) string { return map[string]string{"REPASS_URL": srv.URL}[k] },
		prompt: func(string) (string, error) { return "", errors.New("no terminal") },
		client: srv.Client(),
	}
	if change != nil {
		change(e)
	}
	code := run(context.Background(), args, e)
	return result{stdout.String(), stderr.String(), code}
}

// sendFile sends n random bytes under name and returns the link and the data.
func sendFile(t *testing.T, srv *httptest.Server, name string, n int) (string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	data := writeRandom(t, path, n)
	return lines(ok(t, cli(t, srv, "", nil, nil, "send", path)).stdout)[0], data
}

func sendText(t *testing.T, srv *httptest.Server, text string) string {
	t.Helper()
	return lines(ok(t, cli(t, srv, text, nil, nil, "send")).stdout)[0]
}

func isDownload(r *http.Request) bool {
	return r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/file")
}

// changeDownload serves file downloads with their body passed through change.
func changeDownload(change func([]byte) []byte) func(http.Handler) http.Handler {
	return func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !isDownload(r) {
				h.ServeHTTP(w, r)
				return
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			w.WriteHeader(rec.Code)
			w.Write(change(rec.Body.Bytes()))
		})
	}
}

func count(rc *recorder, prefix, suffix string) int {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	n := 0
	for _, s := range rc.seen {
		if strings.HasPrefix(s, prefix) && strings.HasSuffix(s, suffix) {
			n++
		}
	}
	return n
}

// setTempDir changes the temp directory on every OS; Windows reads TMP and TEMP.
func setTempDir(t *testing.T, dir string) {
	t.Helper()
	for _, k := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(k, dir)
	}
}

func wantEmptyDir(t *testing.T, dir string) {
	t.Helper()
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("left %v, %v", entries, err)
	}
}

// R8.6: with -o -, a failure in a later chunk writes nothing to stdout; only
// --stream passes on the chunks before it.
func TestStdoutIsVerifiedFirst(t *testing.T) {
	const secondChunk = 8 + 65552
	for name, change := range map[string]func([]byte) []byte{
		"truncated in a chunk":      func(b []byte) []byte { return b[:secondChunk+100] },
		"truncated between chunks":  func(b []byte) []byte { return b[:secondChunk] },
		"tampered in a later chunk": func(b []byte) []byte { b[secondChunk+10] ^= 1; return b },
	} {
		t.Run(name, func(t *testing.T) {
			srv := newServer(t, changeDownload(change))
			tmp := t.TempDir()
			link, _ := sendFile(t, srv, "f.bin", 200_000)
			streamed, data := sendFile(t, srv, "f.bin", 200_000)
			setTempDir(t, tmp)
			r := cli(t, srv, "", nil, nil, "get", "-o", "-", link)
			fails(t, r, "decrypt")
			if r.stdout != "" || !strings.Contains(r.stderr, "nothing was written") {
				t.Fatalf("%d bytes on stdout, stderr %q", len(r.stdout), r.stderr)
			}
			wantEmptyDir(t, tmp)

			r = cli(t, srv, "", nil, nil, "get", "-o", "-", "--stream", streamed)
			fails(t, r, "incomplete")
			if !strings.HasPrefix(string(data), r.stdout) || (name != "truncated between chunks" && len(r.stdout) != 65536) {
				t.Fatalf("--stream wrote %d bytes", len(r.stdout))
			}
		})
	}
}

func TestStdoutRoundTrip(t *testing.T) {
	srv := newServer(t, nil)
	for _, args := range [][]string{{"get", "-o", "-"}, {"get", "-o", "-", "--stream"}} {
		for _, n := range []int{0, 65536, 5<<20 + 1} {
			link, data := sendFile(t, srv, "f.bin", n)
			tmp := t.TempDir()
			setTempDir(t, tmp)
			if r := ok(t, cli(t, srv, "", nil, nil, append(args, link)...)); r.stdout != string(data) {
				t.Fatalf("%v: wrong bytes for size %d", args, n)
			}
			wantEmptyDir(t, tmp)
		}
	}
}

// failingWriter fails once n bytes have been written.
type failingWriter struct{ n int }

func (w *failingWriter) Write(p []byte) (int, error) {
	n := min(len(p), w.n)
	w.n -= n
	if n < len(p) {
		return n, errors.New("synthetic pipe failure")
	}
	return n, nil
}

// A failing stdout is an error, and is told apart from bad input.
func TestStdoutFailure(t *testing.T) {
	srv := newServer(t, nil)
	file := func() string { link, _ := sendFile(t, srv, "f.bin", 200_000); return link }
	tmp := t.TempDir()
	for name, args := range map[string][]string{
		"text":   {"get", sendText(t, srv, "some text")},
		"file":   {"get", "-o", "-", file()},
		"stream": {"get", "-o", "-", "--stream", file()},
		"send":   {"send"},
	} {
		t.Run(name, func(t *testing.T) {
			setTempDir(t, tmp)
			r := cliWith(t, srv, "x", func(e *env) { e.stdout = &failingWriter{n: 5} }, args...)
			fails(t, r, "write to stdout: synthetic pipe failure")
			if strings.Contains(r.stderr, "decrypt") || strings.Contains(r.stderr, "nothing was written") {
				t.Fatalf("stderr blames the input: %q", r.stderr)
			}
			if name == "send" && !strings.Contains(r.stderr, "/status/") {
				t.Fatalf("status link lost: %q", r.stderr)
			}
			wantEmptyDir(t, tmp)
		})
	}
}

// Everything that can be checked locally is checked before the one-time open.
func TestPreflightKeepsSecret(t *testing.T) {
	rc := &recorder{}
	srv := newServer(t, rc.wrap)
	link := sendText(t, srv, "still here")
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	for name, args := range map[string][]string{
		"directory":        {"-o", dir},
		"missing parent":   {"-o", filepath.Join(missing, "out")},
		"name too long":    {"-o", filepath.Join(dir, strings.Repeat("x", 5000))},
		"no temp dir":      {"-o", "-"},
		"stream":           {"--stream"},
		"stream to a file": {"--stream", "-o", filepath.Join(dir, "out")},
		"empty path":       {"-o", ""},
	} {
		t.Run(name, func(t *testing.T) {
			setTempDir(t, missing)
			if r := cli(t, srv, "", nil, nil, append([]string{"get", link}, args...)...); r.code == 0 {
				t.Fatal("succeeded")
			}
		})
	}
	wantEmptyDir(t, dir)
	if n := count(rc, "POST", "/open"); n != 0 {
		t.Fatalf("%d opens", n)
	}
	if r := ok(t, cli(t, srv, "", nil, nil, "get", link)); r.stdout != "still here" {
		t.Fatalf("got %q", r.stdout)
	}
}

// answers returns an ask function giving each answer in turn, then an error.
func answers(paths ...string) func(string) (string, error) {
	return func(string) (string, error) {
		if len(paths) == 0 {
			return "", errors.New("no more answers")
		}
		p := paths[0]
		paths = paths[1:]
		return p, nil
	}
}

// A taken or unsafe name is settled before the download, using the same open.
func TestAlternateName(t *testing.T) {
	for _, name := range []string{"taken.bin", ".hidden"} {
		t.Run(name, func(t *testing.T) {
			rc := &recorder{}
			srv := newServer(t, rc.wrap)
			link, data := sendFile(t, srv, name, 100_000)
			refused, _ := sendFile(t, srv, name, 10)
			t.Chdir(t.TempDir())
			os.WriteFile("taken.bin", []byte("mine"), 0o600)
			os.Mkdir("dir", 0o700)

			fails(t, cli(t, srv, "", nil, nil, "get", refused), "nothing was saved")
			if n := count(rc, "GET", "/file"); n != 0 {
				t.Fatalf("downloaded %d times before checking the name", n)
			}
			ok(t, cliWith(t, srv, "", func(e *env) { e.ask = answers("taken.bin", "dir", "no/such/dir", "other.bin") }, "get", link))
			if got, _ := os.ReadFile("other.bin"); !bytes.Equal(got, data) {
				t.Fatal("wrong bytes")
			}
			if got, _ := os.ReadFile("taken.bin"); string(got) != "mine" {
				t.Fatal("existing file was changed")
			}
			if opens, gets := count(rc, "POST", "/open"), count(rc, "GET", "/file"); opens != 2 || gets != 1 {
				t.Fatalf("%d opens, %d downloads", opens, gets)
			}
			if entries, _ := os.ReadDir("."); len(entries) != 3 {
				t.Fatalf("left %v", entries)
			}
		})
	}
}

// A file that appears during the download is not overwritten either.
func TestNameTakenDuringDownload(t *testing.T) {
	rc := &recorder{}
	rc.fake = func(_ int, _ http.ResponseWriter, r *http.Request, _ http.Handler) bool {
		if isDownload(r) {
			os.WriteFile("f.bin", []byte("mine"), 0o600)
		}
		return false
	}
	srv := newServer(t, rc.wrap)
	refused, _ := sendFile(t, srv, "f.bin", 10)
	link, data := sendFile(t, srv, "f.bin", 100_000)
	t.Chdir(t.TempDir())
	fails(t, cli(t, srv, "", nil, nil, "get", refused), "already exists")
	os.Remove("f.bin")
	os.Mkdir("sub", 0o700)
	ok(t, cliWith(t, srv, "", func(e *env) { e.ask = answers("f.bin", "sub/other.bin") }, "get", link))
	if got, _ := os.ReadFile("f.bin"); string(got) != "mine" {
		t.Fatal("existing file was changed")
	}
	if got, _ := os.ReadFile("sub/other.bin"); !bytes.Equal(got, data) {
		t.Fatal("wrong bytes")
	}
	if entries, _ := os.ReadDir("."); len(entries) != 2 {
		t.Fatalf("left %v", entries)
	}
}

// -o PATH still replaces an existing file.
func TestExplicitPathOverwrites(t *testing.T) {
	srv := newServer(t, nil)
	link, data := sendFile(t, srv, "f.bin", 1000)
	out := filepath.Join(t.TempDir(), "out")
	os.WriteFile(out, []byte("old"), 0o600)
	ok(t, cli(t, srv, "", nil, nil, "get", "-o", out, link))
	if got, _ := os.ReadFile(out); !bytes.Equal(got, data) {
		t.Fatal("not replaced")
	}
}

// Ctrl-C during a download removes the temp file.
func TestInterruptCleansUp(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a process can't send itself an interrupt")
	}
	srv := newServer(t, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !isDownload(r) {
				h.ServeHTTP(w, r)
				return
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			w.Write(rec.Body.Bytes()[:100_000])
			w.(http.Flusher).Flush()
			self, _ := os.FindProcess(os.Getpid())
			self.Signal(os.Interrupt)
			<-r.Context().Done()
		})
	})
	link, _ := sendFile(t, srv, "f.bin", 200_000)
	dir := t.TempDir()
	fails(t, cli(t, srv, "", nil, nil, "get", "-o", filepath.Join(dir, "out"), link), "interrupt")
	wantEmptyDir(t, dir)
}

// Ctrl-C while creating or uploading removes the status file, and drops a
// secret that was already created.
func TestInterruptedSendCleansUp(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a process can't send itself an interrupt")
	}
	file := filepath.Join(t.TempDir(), "f.bin")
	writeRandom(t, file, 1000)
	for name, tc := range map[string]struct {
		method string
		burns  int
	}{"create": {"POST", 0}, "upload": {"PUT", 1}} {
		t.Run(name, func(t *testing.T) {
			rc := &recorder{}
			rc.fake = func(_ int, _ http.ResponseWriter, r *http.Request, _ http.Handler) bool {
				if r.Method != tc.method {
					return false
				}
				io.Copy(io.Discard, r.Body) // only then does the server notice a disconnect
				self, _ := os.FindProcess(os.Getpid())
				self.Signal(os.Interrupt)
				<-r.Context().Done()
				return true
			}
			srv := newServer(t, rc.wrap)
			dir := t.TempDir()
			r := cli(t, srv, "", nil, nil, "send", "--status-file", filepath.Join(dir, "status"), file)
			fails(t, r, "interrupt")
			if r.stdout != "" {
				t.Fatalf("stdout = %q", r.stdout)
			}
			wantEmptyDir(t, dir)
			if n := count(rc, "DELETE", ""); n != tc.burns {
				t.Fatalf("%d burns, want %d", n, tc.burns)
			}
		})
	}
}

// An interrupt while the status file is saved also drops the file and the secret.
func TestCancelWhileSavingStatus(t *testing.T) {
	rc := &recorder{}
	srv := newServer(t, rc.wrap)
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	old := closeStatus
	t.Cleanup(func() { closeStatus = old })
	closeStatus = func(f *os.File) error {
		cancel()
		return old(f)
	}
	var stdout, stderr bytes.Buffer
	code := run(ctx, []string{"send", "--status-file", filepath.Join(dir, "status")}, &env{
		stdin: strings.NewReader("x"), stdout: &stdout, stderr: &stderr, client: srv.Client(),
		getenv: func(k string) string { return map[string]string{"REPASS_URL": srv.URL}[k] },
	})
	fails(t, result{stdout.String(), stderr.String(), code}, "canceled")
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q", stdout.String())
	}
	wantEmptyDir(t, dir)
	if n := count(rc, "DELETE", ""); n != 1 {
		t.Fatalf("%d burns, want 1", n)
	}
}

// stuckWriter acts like a blocked stderr during which the process is told to end.
type stuckWriter struct{}

func (stuckWriter) Write([]byte) (int, error) {
	self, _ := os.FindProcess(os.Getpid())
	self.Signal(syscall.SIGTERM)
	time.Sleep(5 * time.Second)
	os.Exit(3) // the signal was caught
	return 0, nil
}

// Once the output is complete, a signal ends the process even if stderr blocks,
// and there is no temp file for it to leave. Each case runs in a child process.
func TestSignalWhilePrintingNote(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a process can't send itself a signal")
	}
	const dirVar = "REPASS_TEST_SIGNAL_DIR"
	for name, tc := range map[string]struct {
		args []string
		file string
	}{
		"stdout":   {[]string{"get", "-o", "-"}, ""},
		"path":     {[]string{"get", "-o", "out"}, "out"},
		"own_name": {[]string{"get"}, "f.bin"},
	} {
		t.Run(name, func(t *testing.T) {
			if dir := os.Getenv(dirVar); dir != "" {
				srv := newServer(t, nil)
				link := sendNoted(t, srv, "note")
				t.Chdir(dir)
				setTempDir(t, dir)
				cliWith(t, srv, "", func(e *env) { e.stderr = stuckWriter{} }, append(tc.args, link)...)
				t.Fatal("nothing was printed")
			}
			dir := t.TempDir()
			cmd := exec.Command(os.Args[0], "-test.run=^TestSignalWhilePrintingNote$/^"+name+"$")
			cmd.Env = append(os.Environ(), dirVar+"="+dir, "TMPDIR="+t.TempDir())
			if out, err := cmd.CombinedOutput(); err == nil || err.Error() != "signal: terminated" {
				t.Fatalf("%v, want an end by the signal\n%s", err, out)
			}
			if tc.file != "" {
				if err := os.Remove(filepath.Join(dir, tc.file)); err != nil {
					t.Fatal(err)
				}
			}
			wantEmptyDir(t, dir)
		})
	}
}

// Once a temp file is gone, its name may be someone else's file.
func TestDiscardOnlyOnce(t *testing.T) {
	for name, remove := range map[string]func(*testing.T, string) string{
		"discarded": func(t *testing.T, _ string) string {
			tmp := tempWith(t, "data")
			discard(tmp)
			os.WriteFile(tmp.Name(), []byte("theirs"), 0o600)
			discard(tmp)
			return tmp.Name()
		},
		"published": func(t *testing.T, dest string) string {
			tmp := tempWith(t, "data")
			if err := publish(context.Background(), tmp, dest, true); err != nil {
				t.Fatal(err)
			}
			os.WriteFile(tmp.Name(), []byte("theirs"), 0o600)
			discard(tmp)
			return tmp.Name()
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := remove(t, filepath.Join(t.TempDir(), "out"))
			if got, _ := os.ReadFile(path); string(got) != "theirs" {
				t.Fatal("removed someone else's file")
			}
		})
	}
}

// cancelAtEOF cancels once all of a download has been received.
type cancelAtEOF struct {
	http.RoundTripper
	cancel func()
}

type cancelBody struct {
	io.ReadCloser
	cancel func()
}

func (c cancelAtEOF) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := c.RoundTripper.RoundTrip(r)
	if err == nil && isDownload(r) {
		res.Body = cancelBody{res.Body, c.cancel}
	}
	return res, err
}

func (b cancelBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.cancel()
	}
	return n, err
}

// An interrupt during the local work after the download still stops the
// command: nothing is published or printed, and no temp file stays.
func TestCancelAfterDownload(t *testing.T) {
	srv := newServer(t, nil)
	for name, args := range map[string][]string{
		"stdout": {"get", "-o", "-"}, "path": {"get", "-o", "out"}, "own name": {"get"},
	} {
		t.Run(name, func(t *testing.T) {
			link, _ := sendFile(t, srv, "f.bin", 200_000)
			dir := t.TempDir()
			t.Chdir(dir)
			setTempDir(t, dir)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var stdout, stderr bytes.Buffer
			client := *srv.Client()
			client.Transport = cancelAtEOF{client.Transport, cancel}
			code := run(ctx, append(args, link), &env{stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr, client: &client})
			fails(t, result{stdout.String(), stderr.String(), code}, "canceled")
			if stdout.Len() != 0 {
				t.Fatalf("%d bytes on stdout", stdout.Len())
			}
			wantEmptyDir(t, dir)
		})
	}
}

// cancelWriter cancels after its first write, which then waits for release.
type cancelWriter struct {
	n       int
	cancel  func()
	release chan struct{}
}

func (w *cancelWriter) Write(p []byte) (int, error) {
	w.n += len(p)
	w.cancel()
	<-w.release
	return len(p), nil
}

// An interrupt stops the final write, even one that a full pipe blocks.
func TestCancelDuringReplay(t *testing.T) {
	srv := newServer(t, nil)
	for _, blocked := range []bool{false, true} {
		link, _ := sendFile(t, srv, "f.bin", 1<<20)
		dir := t.TempDir()
		setTempDir(t, dir)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		w := &cancelWriter{cancel: cancel, release: make(chan struct{})}
		if blocked {
			defer close(w.release)
		} else {
			close(w.release)
		}
		var stderr bytes.Buffer
		code := run(ctx, []string{"get", "-o", "-", link}, &env{stdin: strings.NewReader(""), stdout: w, stderr: &stderr, client: srv.Client()})
		fails(t, result{"", stderr.String(), code}, "the output is incomplete")
		if w.n >= 1<<20 {
			t.Fatal("wrote everything")
		}
		wantEmptyDir(t, dir)
	}
}

// noHardLinks makes publish use its fallback, after calling before.
func noHardLinks(t *testing.T, before func(dest string)) {
	t.Helper()
	old := link
	t.Cleanup(func() { link = old })
	link = func(_, dest string) error {
		before(dest)
		return errors.New("synthetic: hard links not supported")
	}
}

func tempWith(t *testing.T, data string) *tempFile {
	t.Helper()
	tmp, err := newTemp(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { discard(tmp) })
	if _, err := tmp.WriteString(data); err != nil {
		t.Fatal(err)
	}
	return tmp
}

// replaceCtx puts someone else's file at dest as soon as dest exists, which is
// in the middle of the copy, and then reports err.
type replaceCtx struct {
	context.Context
	dest string
	err  error
}

func (c replaceCtx) Err() error {
	if _, err := os.Stat(c.dest); err != nil {
		return nil
	}
	os.Remove(c.dest)
	os.WriteFile(c.dest, []byte("theirs"), 0o600)
	return c.err
}

// Without hard links, publishing still never replaces or removes another file.
func TestPublishWithoutHardLinks(t *testing.T) {
	read := func(path string) string { b, _ := os.ReadFile(path); return string(b) }
	t.Run("free", func(t *testing.T) {
		noHardLinks(t, func(string) {})
		dest := filepath.Join(t.TempDir(), "out")
		if err := publish(context.Background(), tempWith(t, "data"), dest, false); err != nil || read(dest) != "data" {
			t.Fatalf("%v, %q", err, read(dest))
		}
	})
	t.Run("taken", func(t *testing.T) {
		noHardLinks(t, func(dest string) { os.WriteFile(dest, []byte("theirs"), 0o600) })
		dest := filepath.Join(t.TempDir(), "out")
		if err := publish(context.Background(), tempWith(t, "data"), dest, false); err != errTaken || read(dest) != "theirs" {
			t.Fatalf("%v, %q", err, read(dest))
		}
	})
	for name, cause := range map[string]error{"replaced": nil, "replaced, then fails": context.Canceled} {
		t.Run(name, func(t *testing.T) {
			if runtime.GOOS == "windows" {
				t.Skip("an open file can't be replaced")
			}
			noHardLinks(t, func(string) {})
			dest := filepath.Join(t.TempDir(), "out")
			err := publish(replaceCtx{context.Background(), dest, cause}, tempWith(t, "data"), dest, false)
			if !errors.Is(err, cause) || read(dest) != "theirs" {
				t.Fatalf("%v, %q", err, read(dest))
			}
		})
	}
	t.Run("interrupted", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		noHardLinks(t, func(string) { cancel() })
		dest := filepath.Join(t.TempDir(), "out")
		err := publish(ctx, tempWith(t, "data"), dest, false)
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "was left") || read(dest) != "" {
			t.Fatalf("%v, %q", err, read(dest))
		}
	})
}

func TestCancelBeforePublish(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, overwrite := range []bool{false, true} {
		dir := t.TempDir()
		if err := publish(ctx, tempWith(t, "data"), filepath.Join(dir, "out"), overwrite); !errors.Is(err, context.Canceled) {
			t.Fatalf("overwrite %v: %v", overwrite, err)
		}
		wantEmptyDir(t, dir)
	}
}

// An interrupt while copying to another path leaves neither file nor temp file.
func TestCancelAlternatePath(t *testing.T) {
	t.Chdir(t.TempDir())
	os.WriteFile("f.bin", []byte("mine"), 0o600)
	os.Mkdir("sub", 0o700)
	ctx, cancel := context.WithCancel(context.Background())
	e := &env{ask: func(string) (string, error) { cancel(); return "sub/other.bin", nil }}
	if _, err := saveNew(ctx, e, "f.bin", "f.bin", tempWith(t, ""), strings.NewReader("data")); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	wantEmptyDir(t, "sub")
}

// Only an explicit -o - means stdout; from the sender or the prompt, "-" is a file name.
func TestDashIsAFileName(t *testing.T) {
	for _, name := range []string{"-", "taken.bin"} {
		t.Run(name, func(t *testing.T) {
			srv := newServer(t, nil)
			link, data := sendFile(t, srv, name, 1000)
			t.Chdir(t.TempDir())
			os.WriteFile("taken.bin", []byte("mine"), 0o600)
			r := ok(t, cliWith(t, srv, "", func(e *env) { e.ask = answers("-") }, "get", link))
			if got, _ := os.ReadFile("-"); r.stdout != "" || !bytes.Equal(got, data) {
				t.Fatalf("%d bytes on stdout, %d in the file", len(r.stdout), len(got))
			}
		})
	}
}

// sendNoted sends a small file with a note, which only the web app can add.
func sendNoted(t *testing.T, srv *httptest.Server, note string) string {
	t.Helper()
	key, err := envelope.NewKey(rand.Reader, false)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := key.Derive(nil)
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := json.Marshal(fileMeta{K: "file", Name: "f.bin", Size: 4, Note: note})
	sealed, err := ks.SealMeta(rand.Reader, plain)
	if err != nil {
		t.Fatal(err)
	}
	var created struct {
		ID          string `json:"id"`
		UploadToken string `json:"upload_token"`
	}
	if err := call(context.Background(), srv.Client(), "POST", srv.URL+"/api/secrets", nil, map[string]any{
		"expires_in": 3600, "one_time": true, "meta": b64.EncodeToString(sealed), "file_size": envelope.StreamSize(4),
		"verifier": b64.EncodeToString(ks.Verifier[:]), "key_verifier": b64.EncodeToString(ks.KeyVerifier[:]),
	}, &created); err != nil {
		t.Fatal(err)
	}
	if err := upload(context.Background(), srv.Client(), srv.URL+"/api/secrets/"+created.ID, created.UploadToken, ks, strings.NewReader("data")); err != nil {
		t.Fatal(err)
	}
	return srv.URL + "/s/" + created.ID + "#" + key.String()
}

// The decrypted note is shown only once the file has been written.
func TestNoteOnlyAfterSuccess(t *testing.T) {
	srv := newServer(t, nil)
	t.Chdir(t.TempDir())
	for _, args := range [][]string{{"get"}, {"get", "-o", "out"}, {"get", "-o", "-"}, {"get", "-o", "-", "--stream"}} {
		if r := ok(t, cli(t, srv, "", nil, nil, append(args, sendNoted(t, srv, marker))...)); !strings.Contains(r.stderr, "Note: "+marker) {
			t.Fatalf("%v: stderr = %q", args, r.stderr)
		}
	}
	for _, args := range [][]string{{"get"}, {"get", "-o", "-"}, {"get", "-o", "-", "--stream"}} { // f.bin exists now
		r := cliWith(t, srv, "", func(e *env) { e.stdout = &failingWriter{} }, append(args, sendNoted(t, srv, marker))...)
		fails(t, r, "repass: ")
		if strings.Contains(r.stderr, marker) {
			t.Fatalf("%v: stderr = %q", args, r.stderr)
		}
	}
}

// Only the API's own error codes are repeated, not anything that looks like one.
func TestUnknownErrorCodeIsNotRepeated(t *testing.T) {
	const secret = "synthetic_privacy_marker"
	r := cli(t, newServer(t, fixed(http.StatusBadRequest, `{"error":"`+secret+`"}`)), "x", nil, nil, "send")
	fails(t, r, "server returned 400")
	if strings.Contains(r.stderr, secret) {
		t.Fatalf("echoed: %q", r.stderr)
	}
	fails(t, cli(t, newServer(t, fixed(http.StatusTooManyRequests, `{"error":"rate_limited"}`)), "x", nil, nil, "send"), "429 rate_limited")

	r = cli(t, newServer(t, nil), "x", nil, nil, "send", "--expiry", secret)
	fails(t, r, "invalid expiry")
	if strings.Contains(r.stderr, secret) {
		t.Fatalf("echoed: %q", r.stderr)
	}
}

// endless counts how much of an unbounded input is read.
type endless struct{ n int }

func (r *endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	r.n += len(p)
	return len(p), nil
}

func TestLinkFromStdin(t *testing.T) {
	srv := newServer(t, nil)
	for _, end := range []string{"", "\n", "\r\n"} {
		if r := ok(t, cli(t, srv, sendText(t, srv, "piped link")+end, nil, nil, "get", "-")); r.stdout != "piped link" {
			t.Fatalf("got %q", r.stdout)
		}
	}
	fails(t, cli(t, srv, "\n", nil, nil, "get", "-"), "no link")
	in := &endless{}
	fails(t, cliWith(t, srv, "", func(e *env) { e.stdin = in }, "get", "-"), "too long")
	if in.n > 64<<10 {
		t.Fatalf("read %d bytes", in.n)
	}
}

func TestStatusFile(t *testing.T) {
	rc := &recorder{}
	srv := newServer(t, rc.wrap)
	path := filepath.Join(t.TempDir(), "status")
	r := ok(t, cli(t, srv, "x", nil, nil, "send", "--status-file", path))
	got, err := os.ReadFile(path)
	if err != nil || !strings.HasPrefix(string(got), srv.URL+"/status/") || len(lines(string(got))) != 1 {
		t.Fatalf("status file = %q, %v", got, err)
	}
	if r.stderr != "" {
		t.Fatalf("stderr = %q", r.stderr)
	}
	if st, _ := os.Stat(path); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}

	// Refused before anything is created on the server.
	creates := count(rc, "POST", "/api/secrets")
	fails(t, cli(t, srv, "x", nil, nil, "send", "--status-file", path), "status file")
	fails(t, cli(t, srv, "x", nil, nil, "send", "--status-file", ""), "status file")
	fails(t, cli(t, srv, "x", nil, nil, "send", "--status-file", path+"2", "--no-status"), "--no-status")
	if n := count(rc, "POST", "/api/secrets"); n != creates {
		t.Fatalf("%d creates, want %d", n, creates)
	}
	if again, _ := os.ReadFile(path); !bytes.Equal(again, got) {
		t.Fatal("existing status file was changed")
	}
	if r := ok(t, cli(t, srv, "x", nil, nil, "send", "--no-status")); r.stderr != "" {
		t.Fatalf("--no-status: stderr = %q", r.stderr)
	}
}

// fixed answers every request with status and body.
func fixed(status int, body string) func(http.Handler) http.Handler {
	return func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			io.WriteString(w, body)
		})
	}
}

// A create response without usable fields is an error, not a broken link.
func TestInvalidCreateResponse(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f.bin")
	writeRandom(t, file, 10)
	for name, tc := range map[string]struct {
		body, stdin string
		args        []string
		burns       int
	}{
		"not JSON":          {body: marker, args: []string{"send"}},
		"empty":             {body: `{}`, args: []string{"send"}},
		"no status token":   {body: `{"id":"abc"}`, args: []string{"send"}},
		"no id":             {body: `{"status_token":"` + marker + `"}`, args: []string{"send"}},
		"bad id":            {body: `{"id":"../` + marker + `\n","status_token":"abc"}`, args: []string{"send"}},
		"bad status token":  {body: `{"id":"abc","status_token":"` + marker + `\n"}`, args: []string{"send"}},
		"no upload token":   {body: `{"id":"abc","status_token":"` + marker + `"}`, args: []string{"send", file}, burns: 1},
		"type of the field": {body: `{"id":7,"status_token":"` + marker + `"}`, args: []string{"send"}},
	} {
		t.Run(name, func(t *testing.T) {
			rc := &recorder{}
			srv := newServer(t, func(h http.Handler) http.Handler { return rc.wrap(fixed(http.StatusCreated, tc.body)(h)) })
			status := filepath.Join(t.TempDir(), "status")
			r := cli(t, srv, "x", nil, nil, append(tc.args, "--status-file", status)...)
			fails(t, r, "invalid response")
			if r.stdout != "" || strings.Contains(r.stderr, marker) {
				t.Fatalf("stdout %q, stderr %q", r.stdout, r.stderr)
			}
			wantEmptyDir(t, filepath.Dir(status))
			if n := count(rc, "DELETE", ""); n != tc.burns {
				t.Fatalf("%d burns, want %d", n, tc.burns)
			}
		})
	}
}

// Storing a part and completing an upload answer 204. Any other 2xx, such as a
// proxy's HTML page, is no proof of either: no retry, no link, and a burn.
func TestUploadNeedsNoContent(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f.bin")
	writeRandom(t, file, 10)
	for _, step := range []struct{ method, suffix string }{{"PUT", "/file/0"}, {"POST", "/file/complete"}} {
		for _, status := range []int{http.StatusOK, http.StatusCreated, http.StatusAccepted} {
			t.Run(fmt.Sprintf("%s %d", step.suffix, status), func(t *testing.T) {
				rc := &recorder{}
				rc.fake = func(_ int, w http.ResponseWriter, r *http.Request, _ http.Handler) bool {
					if r.Method != step.method || !strings.HasSuffix(r.URL.Path, step.suffix) {
						return false
					}
					w.Header().Set("Content-Type", "text/html")
					w.WriteHeader(status)
					io.WriteString(w, "<html>"+marker+"</html>")
					return true
				}
				srv := newServer(t, rc.wrap)
				r := cli(t, srv, "", nil, nil, "send", file)
				fails(t, r, "invalid response")
				if r.stdout != "" || strings.Contains(r.stderr, marker) {
					t.Fatal("printed a link or the response body")
				}
				tries, burns := 0, 0
				for _, line := range rc.seen {
					if strings.HasPrefix(line, step.method+" ") && strings.HasSuffix(line, step.suffix) {
						tries++
					}
					if strings.HasPrefix(line, "DELETE ") {
						burns++
					}
				}
				if tries != 1 || burns != 1 {
					t.Fatalf("%d tries and %d burns, want 1 each", tries, burns)
				}
			})
		}
	}
}

func TestMissingDownloadToken(t *testing.T) {
	srv := newServer(t, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasSuffix(r.URL.Path, "/open") {
				h.ServeHTTP(w, r)
				return
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			io.WriteString(w, strings.Replace(rec.Body.String(), "download_token", "other", 1))
		})
	})
	link, _ := sendFile(t, srv, "f.bin", 10)
	fails(t, cli(t, srv, "", nil, nil, "get", "-o", "-", link), "invalid response")
}

// Errors never repeat links, ids, tokens or option values: they end up in logs.
func TestErrorsDontEcho(t *testing.T) {
	good := newServer(t, nil)
	key := lines(ok(t, cli(t, good, "x", nil, nil, "send", "--split")).stdout)[1]
	closed := newServer(t, nil)
	closed.Close()
	redirect := newServer(t, func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "http://%zz/"+marker)
			w.WriteHeader(http.StatusTemporaryRedirect)
		})
	})
	apiErr := newServer(t, fixed(http.StatusBadRequest, `{"error":"`+marker+`"}`))
	garbage := newServer(t, fixed(http.StatusOK, marker))
	path := "/s/" + marker + "#" + key
	for name, tc := range map[string]struct {
		srv   *httptest.Server
		stdin string
		args  []string
	}{
		"not a link":        {good, "", []string{"get", marker}},
		"status link":       {good, "", []string{"get", good.URL + "/status/abc#" + marker}},
		"unparsable":        {good, "", []string{"get", "http://%zz/" + marker}},
		"scheme":            {good, "", []string{"get", "ftp://host" + path}},
		"bad key":           {good, "", []string{"get", good.URL + "/s/abc#" + marker}},
		"stdin":             {good, marker, []string{"get", "-"}},
		"not found":         {good, "", []string{"get", good.URL + path}},
		"refused":           {closed, "", []string{"get", closed.URL + path}},
		"redirect":          {redirect, "", []string{"get", redirect.URL + path}},
		"server error code": {apiErr, "", []string{"get", apiErr.URL + path}},
		"garbage":           {garbage, "", []string{"get", garbage.URL + path}},
		"bool flag value":   {good, "", []string{"get", "--password=" + marker, good.URL + path}},
		"unknown flag":      {good, "", []string{"get", "--" + marker}},
		"output path":       {good, "", []string{"get", "-o", marker + "/x", good.URL + path}},
		"send a link":       {good, "", []string{"send", good.URL + path}},
		"expiry":            {good, "x", []string{"send", "--expiry", marker}},
	} {
		t.Run(name, func(t *testing.T) {
			r := cli(t, tc.srv, tc.stdin, nil, nil, tc.args...)
			fails(t, r, "repass: ")
			if strings.Contains(r.stdout+r.stderr, marker) || strings.Contains(r.stderr, key) {
				t.Fatalf("echoed: %q", r.stderr)
			}
		})
	}
	r := cliWith(t, good, "x", func(e *env) {
		e.getenv = func(k string) string {
			return map[string]string{"REPASS_URL": good.URL, "REPASS_TOKEN": marker + "\n"}[k]
		}
	}, "send")
	fails(t, r, "REPASS_TOKEN")
	if strings.Contains(r.stderr, marker) {
		t.Fatalf("echoed: %q", r.stderr)
	}
}
