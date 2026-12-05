// Command repass sends and opens repass secrets from the terminal. Everything
// is encrypted and decrypted locally; the server sees only ciphertext.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/term"

	"repass/internal/envelope"
)

const usage = `Usage:
  repass send [FILE|-] [--expiry 1d] [--keep] [--password] [--split]
      Encrypts FILE, or text from stdin, and prints the link (and, with --split,
      the key on a second line). The private status link goes to stderr.
  repass get <link> [--key KEY] [--password] [-o PATH]
      Opens a link. Text goes to stdout; a file is saved under its own name in
      the current directory (never overwriting), or to PATH (- for stdout).
      A file is renamed into place only once fully verified; with -o - output
      streams as it decrypts, so check the exit status.

Environment:
  REPASS_URL    server for send, e.g. https://repass.example.com
  REPASS_TOKEN  API token, sent as a bearer token when creating
`

// maxPart is the largest upload part the server accepts: 64 sealed chunks plus the stream header.
const maxPart = 64*(envelope.ChunkSize+16) + 8

const retries = 3 // per request, after the first attempt

var retryDelay = time.Second // doubled after each retry

// stallTimeout aborts a request when no bytes move for this long: nothing of
// the request body sent, no response, or nothing of the response body
// received. It bounds a hung server without capping slow, large transfers.
var stallTimeout = time.Minute

var errStalled = errors.New("the server stopped responding")

var b64 = base64.RawURLEncoding

// env is what the command reads and writes; tests replace it.
type env struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	getenv         func(string) string
	prompt         func(label string) (string, error) // reads a password without echo
	client         *http.Client
}

func main() {
	e := &env{
		stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr,
		getenv: os.Getenv, prompt: promptTTY, client: http.DefaultClient,
	}
	os.Exit(run(context.Background(), os.Args[1:], e))
}

// promptTTY reads a password from the terminal, so stdin stays free for the secret.
func promptTTY(label string) (string, error) {
	in, out, err := openTTY()
	if err != nil {
		return "", errors.New("a password needs a terminal")
	}
	defer in.Close()
	defer out.Close()
	fmt.Fprint(out, label)
	p, err := term.ReadPassword(int(in.Fd()))
	fmt.Fprintln(out)
	return string(p), err
}

func run(ctx context.Context, args []string, e *env) int {
	var err error
	switch {
	case len(args) > 0 && args[0] == "send":
		err = send(ctx, args[1:], e)
	case len(args) > 0 && args[0] == "get":
		err = get(ctx, args[1:], e)
	default:
		fmt.Fprint(e.stderr, usage)
		return 2
	}
	if errors.Is(err, flag.ErrHelp) {
		return 2
	}
	if err != nil {
		fmt.Fprintf(e.stderr, "repass: %v\n", err)
		return 1
	}
	return 0
}

// parseArgs parses flags placed before or after the positional arguments.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func newFlags(name string, e *env) *flag.FlagSet {
	fs := flag.NewFlagSet("repass "+name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	fs.Usage = func() { fmt.Fprint(e.stderr, usage) }
	return fs
}

// parseExpiry reads 1h, 1d, 1w, Nd, Nw, or a Go duration as whole seconds.
func parseExpiry(s string) (int64, error) {
	var d time.Duration
	var err error
	if n, ok := strings.CutSuffix(s, "d"); ok {
		d, err = days(n, 1)
	} else if n, ok := strings.CutSuffix(s, "w"); ok {
		d, err = days(n, 7)
	} else {
		d, err = time.ParseDuration(s)
	}
	if err != nil || d <= 0 || d%time.Second != 0 {
		return 0, fmt.Errorf("invalid expiry %q (use e.g. 1h, 1d, 1w, 90m)", s)
	}
	return int64(d / time.Second), nil
}

func days(n string, per int64) (time.Duration, error) {
	v, err := strconv.ParseUint(n, 10, 63) // digits only, no sign
	if err != nil || v > uint64(math.MaxInt64/int64(24*time.Hour)/per) {
		return 0, errors.New("bad number")
	}
	return time.Duration(int64(v)*per) * 24 * time.Hour, nil
}

type fileMeta struct {
	K    string `json:"k"`
	Name string `json:"name"`
	Type string `json:"type"`
	Size int64  `json:"size"`
	Note string `json:"note,omitempty"`
}

type textMeta struct {
	K    string `json:"k"`
	Text string `json:"text"`
}

func send(ctx context.Context, args []string, e *env) error {
	fs := newFlags("send", e)
	expiry := fs.String("expiry", "1d", "how long the secret lasts: 1h, 1d, 1w, or e.g. 90m")
	keep := fs.Bool("keep", false, "allow opening until expiry instead of once")
	withPassword := fs.Bool("password", false, "also require a password (prompted)")
	split := fs.Bool("split", false, "print the key separately from the link")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return errors.New("send takes at most one FILE")
	}
	expiresIn, err := parseExpiry(*expiry)
	if err != nil {
		return err
	}
	base := strings.TrimRight(e.getenv("REPASS_URL"), "/")
	if base == "" {
		return errors.New("set REPASS_URL to the server address")
	}

	var password string
	if *withPassword {
		if password, err = e.prompt("Password: "); err != nil {
			return err
		}
		again, err := e.prompt("Repeat password: ")
		if err != nil {
			return err
		}
		if password == "" {
			return errors.New("the password is empty")
		}
		if again != password {
			return errors.New("the passwords don't match")
		}
	}

	var meta any
	var file *os.File
	var fileSize int64
	if len(pos) == 1 && pos[0] != "-" {
		if file, err = os.Open(pos[0]); err != nil {
			return err
		}
		defer file.Close()
		st, err := file.Stat()
		if err != nil {
			return err
		}
		if !st.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", pos[0])
		}
		fileSize = st.Size()
		name := filepath.Base(pos[0])
		meta = fileMeta{K: "file", Name: name, Type: mime.TypeByExtension(filepath.Ext(name)), Size: fileSize}
	} else {
		if f, ok := e.stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
			eof := "Ctrl-D on a new line"
			if runtime.GOOS == "windows" {
				eof = "Ctrl-Z, then Enter"
			}
			fmt.Fprintf(e.stderr, "Type the secret, then press %s.\n", eof)
		}
		text, err := io.ReadAll(e.stdin)
		if err != nil {
			return err
		}
		if len(text) == 0 {
			return errors.New("nothing to send: give a FILE or pipe text to stdin")
		}
		meta = textMeta{K: "text", Text: string(text)}
	}

	key, err := envelope.NewKey(rand.Reader, password != "")
	if err != nil {
		return err
	}
	ks, err := key.Derive([]byte(password))
	if err != nil {
		return err
	}
	plain, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	sealed, err := ks.SealMeta(rand.Reader, plain)
	if err != nil {
		return err
	}
	body := map[string]any{
		"expires_in":   expiresIn,
		"one_time":     !*keep,
		"meta":         b64.EncodeToString(sealed),
		"verifier":     b64.EncodeToString(ks.Verifier[:]),
		"key_verifier": b64.EncodeToString(ks.KeyVerifier[:]),
	}
	if file != nil {
		body["file_size"] = envelope.StreamSize(fileSize)
	}
	headers := map[string]string{}
	if tok := e.getenv("REPASS_TOKEN"); tok != "" {
		headers["Authorization"] = "Bearer " + tok
	}
	var created struct {
		ID          string `json:"id"`
		StatusToken string `json:"status_token"`
		UploadToken string `json:"upload_token"`
	}
	err = call(ctx, e.client, "POST", base+"/api/secrets", headers, body, &created)
	var ae *apiError
	if errors.As(err, &ae) {
		switch ae.code {
		case "auth_required":
			return errors.New("this server needs an API token: set REPASS_TOKEN")
		case "invalid_token":
			return errors.New("the server rejected REPASS_TOKEN")
		}
	}
	if err != nil {
		return err
	}
	secretPath := base + "/api/secrets/" + url.PathEscape(created.ID)
	if file != nil {
		if err := upload(ctx, e.client, secretPath, created.UploadToken, ks, file); err != nil {
			// Drop the half-uploaded secret now rather than at the sweep.
			call(ctx, e.client, "DELETE", secretPath, map[string]string{"X-Status-Token": created.StatusToken}, nil, nil)
			return fmt.Errorf("upload: %w", err)
		}
	}

	link := base + "/s/" + url.PathEscape(created.ID)
	if *split {
		fmt.Fprintf(e.stdout, "%s\n%s\n", link, key)
	} else {
		fmt.Fprintf(e.stdout, "%s#%s\n", link, key)
	}
	fmt.Fprintf(e.stderr, "Private status link: %s/status/%s#%s\n", base, url.PathEscape(created.ID), created.StatusToken)
	return nil
}

// upload encrypts file and sends it as sequential parts, then completes the upload.
func upload(ctx context.Context, c *http.Client, secretPath, token string, ks envelope.Keys, file io.Reader) error {
	pr, pw := io.Pipe()
	go func() {
		w, err := ks.NewWriter(rand.Reader, pw)
		if err == nil {
			_, err = io.Copy(w, file)
		}
		if err == nil {
			err = w.Close()
		}
		pw.CloseWithError(err)
	}()
	defer pr.Close()
	auth := map[string]string{"Authorization": "Upload " + token}
	for part := 0; ; part++ {
		// A fresh buffer per part: after an error response the transport may
		// still be reading the previous part's body.
		buf := make([]byte, maxPart)
		n, err := io.ReadFull(pr, buf)
		if err == io.EOF {
			break // the stream always ends with a final chunk, so part 0 is never empty
		}
		if err != nil && err != io.ErrUnexpectedEOF {
			return err
		}
		partURL := fmt.Sprintf("%s/file/%d", secretPath, part)
		body := buf[:n]
		// Parts go strictly in order, so a 409 on a retry means an earlier attempt was stored.
		landed := func(err error) bool {
			var ae *apiError
			return errors.As(err, &ae) && ae.code == "out_of_order"
		}
		if err := withRetry(ctx, func() error { return call(ctx, c, "PUT", partURL, auth, body, nil) }, landed); err != nil {
			return err
		}
	}
	return withRetry(ctx, func() error { return call(ctx, c, "POST", secretPath+"/file/complete", auth, nil, nil) }, nil)
}

// withRetry retries network errors and 5xx responses. landed tells whether a
// retry's error means an earlier attempt succeeded.
func withRetry(ctx context.Context, send func() error, landed func(error) bool) error {
	delay := retryDelay
	for attempt := 0; ; attempt++ {
		err := send()
		if err == nil || (attempt > 0 && landed != nil && landed(err)) {
			return nil
		}
		var ae *apiError
		transient := !errors.As(err, &ae) || ae.status >= 500
		if !transient || attempt >= retries || ctx.Err() != nil {
			return err
		}
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return ctx.Err()
		}
		delay *= 2
	}
}

// apiError is a non-2xx response.
type apiError struct {
	status int
	code   string
}

func (e *apiError) Error() string {
	if e.code == "" {
		return fmt.Sprintf("server returned %d", e.status)
	}
	return fmt.Sprintf("server returned %d %s", e.status, e.code)
}

// call sends a request; body []byte goes raw, anything else as JSON. A 2xx JSON
// response is decoded into out when it is non-nil.
func call(ctx context.Context, c *http.Client, method, u string, headers map[string]string, body, out any) error {
	res, err := do(ctx, c, method, u, headers, body)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if out == nil {
		return nil
	}
	return json.NewDecoder(res.Body).Decode(out)
}

// do sends a request and returns a 2xx response, or an error. The request is
// aborted with errStalled after stallTimeout without progress (see stallTimeout);
// closing the response body ends the watch.
func do(ctx context.Context, c *http.Client, method, u string, headers map[string]string, body any) (*http.Response, error) {
	var buf []byte
	ctype := ""
	switch b := body.(type) {
	case nil:
	case []byte:
		buf, ctype = b, "application/octet-stream"
	default:
		var err error
		if buf, err = json.Marshal(b); err != nil {
			return nil, err
		}
		ctype = "application/json"
	}
	ctx, cancel := context.WithCancelCause(ctx)
	timer := time.AfterFunc(stallTimeout, func() { cancel(errStalled) })
	stop := func() {
		timer.Stop()
		cancel(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		stop()
		return nil, err
	}
	if ctype != "" {
		req.Body = io.NopCloser(&progressReader{r: bytes.NewReader(buf), timer: timer})
		req.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(&progressReader{r: bytes.NewReader(buf), timer: timer}), nil
		}
		req.ContentLength = int64(len(buf))
		req.Header.Set("Content-Type", ctype)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := c.Do(req)
	if err != nil {
		stop()
		return nil, stalled(ctx, err)
	}
	timer.Reset(stallTimeout)
	if res.StatusCode/100 != 2 {
		defer stop()
		defer res.Body.Close()
		var e struct {
			Error string `json:"error"`
		}
		json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&e)
		return nil, &apiError{status: res.StatusCode, code: e.Error}
	}
	res.Body = &progressBody{ReadCloser: res.Body, ctx: ctx, timer: timer, stop: stop}
	return res, nil
}

// stalled replaces err with errStalled when the stall timer cancelled ctx.
func stalled(ctx context.Context, err error) error {
	if errors.Is(context.Cause(ctx), errStalled) {
		return fmt.Errorf("%w (nothing for %s)", errStalled, stallTimeout)
	}
	return err
}

// progressReader restarts the stall timer whenever request body bytes are read.
type progressReader struct {
	r     io.Reader
	timer *time.Timer
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.timer.Reset(stallTimeout)
	}
	return n, err
}

// progressBody restarts the stall timer whenever response bytes arrive, and
// stops it on Close.
type progressBody struct {
	io.ReadCloser
	ctx   context.Context
	timer *time.Timer
	stop  func()
}

func (p *progressBody) Read(b []byte) (int, error) {
	n, err := p.ReadCloser.Read(b)
	if n > 0 {
		p.timer.Reset(stallTimeout)
	}
	if err != nil && err != io.EOF {
		err = stalled(p.ctx, err)
	}
	return n, err
}

func (p *progressBody) Close() error {
	err := p.ReadCloser.Close()
	p.stop()
	return err
}

func get(ctx context.Context, args []string, e *env) error {
	fs := newFlags("get", e)
	keyFlag := fs.String("key", "", "the key, for a link sent without one")
	fs.Bool("password", false, "prompt for the password (also done when the key requires one)")
	output := fs.String("o", "", "write to PATH (- for stdout) instead of the default")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("get takes one link")
	}
	notSecret := fmt.Errorf("%q is not a secret link", pos[0])
	link, err := url.Parse(pos[0])
	if err != nil {
		return notSecret
	}
	id, isSecret := strings.CutPrefix(link.EscapedPath(), "/s/")
	if link.Host == "" || !isSecret || id == "" || strings.Contains(id, "/") {
		return notSecret
	}
	keyString := *keyFlag
	if keyString == "" {
		keyString = link.Fragment
	}
	if keyString == "" {
		return errors.New("this link has no key: give it with --key")
	}
	key, err := envelope.ParseKey(strings.TrimSpace(keyString))
	if err != nil {
		return errors.New("the key isn't valid; check that you copied all of it")
	}
	var password string
	if key.Password {
		if password, err = e.prompt("Password: "); err != nil {
			return err
		}
		if password == "" {
			return errors.New("this secret needs a password")
		}
	}
	ks, err := key.Derive([]byte(password))
	if err != nil {
		return err
	}

	secretPath := link.Scheme + "://" + link.Host + "/api/secrets/" + id
	var opened struct {
		Meta          string `json:"meta"`
		DownloadToken string `json:"download_token"`
	}
	err = call(ctx, e.client, "POST", secretPath+"/open", nil, map[string]string{
		"key_verifier": b64.EncodeToString(ks.KeyVerifier[:]),
		"verifier":     b64.EncodeToString(ks.Verifier[:]),
	}, &opened)
	var ae *apiError
	if errors.As(err, &ae) {
		switch ae.code {
		case "not_found":
			return errors.New("secret not found: it doesn't exist, was already opened, or has expired")
		case "wrong_key":
			return errors.New("wrong key: it doesn't match this secret")
		case "wrong_password":
			return errors.New("wrong password; the secret was not opened (10 wrong passwords delete it)")
		}
	}
	if err != nil {
		return err
	}
	sealed, err := b64.DecodeString(opened.Meta)
	var plain []byte
	if err == nil {
		plain, err = ks.OpenMeta(sealed)
	}
	var meta struct {
		K    string  `json:"k"`
		Text *string `json:"text"`
		fileMeta
	}
	if err == nil {
		err = json.Unmarshal(plain, &meta)
	}
	if err != nil {
		return errors.New("the secret was opened but couldn't be decrypted, so it may now be deleted")
	}

	switch {
	case meta.K == "text" && meta.Text != nil:
		text := *meta.Text
		if (*output == "" || *output == "-") && isTerminal(e.stdout) {
			text = printable(text) // piped or saved output stays byte-exact
		}
		return writeOut(*output, e.stdout, strings.NewReader(text))
	case meta.K == "file" && opened.DownloadToken != "":
		if meta.Note != "" {
			fmt.Fprintf(e.stderr, "Note: %s\n", printable(meta.Note))
		}
		res, err := do(ctx, e.client, "GET", secretPath+"/file", map[string]string{"Authorization": "Download " + opened.DownloadToken}, nil)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		r, err := ks.NewReader(res.Body)
		if err != nil {
			return fmt.Errorf("decrypt: %w", err)
		}
		dest := *output
		if dest == "" {
			if dest = safeName(meta.Name); dest == "" {
				return fmt.Errorf("the file name %q isn't safe to use: give a path with -o", meta.Name)
			}
			if _, err := os.Lstat(dest); err == nil {
				return fmt.Errorf("%s already exists: give another path with -o", dest)
			}
		}
		if err := writeOut(dest, e.stdout, r); err != nil {
			return err
		}
		if dest != "-" {
			fmt.Fprintf(e.stderr, "Saved %s\n", dest)
		}
		return nil
	}
	return errors.New("the secret was opened but its contents aren't understood by this version")
}

// safeName returns name if it is a plain, visible file name that is safe to
// create on any OS, else "". The sender chooses it, so it must not be a path,
// a dotfile (.npmrc, .envrc), a Windows device or stream name, or contain
// control or formatting characters (terminal escapes, bidi overrides).
func safeName(name string) string {
	if name == "" || name[0] == '.' || strings.ContainsAny(name, `/\:<>"|?*`) ||
		strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return ""
	}
	for _, c := range name {
		if !unicode.IsPrint(c) && c != ' ' {
			return ""
		}
	}
	base, _, _ := strings.Cut(strings.ToUpper(name), ".")
	switch base {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return ""
	}
	return name
}

// printable escapes control and formatting characters other than newline and
// tab, so sender-chosen text can't drive the terminal (escape sequences, bidi
// overrides).
func printable(s string) string {
	var b strings.Builder
	for _, c := range s {
		if unicode.IsPrint(c) || c == '\n' || c == '\t' {
			b.WriteRune(c)
		} else {
			q := strconv.QuoteRune(c)
			b.WriteString(q[1 : len(q)-1])
		}
	}
	return b.String()
}

// isTerminal reports whether w is a terminal.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// writeOut copies r to stdout (dest "" or "-") or to the file dest. A file is
// written to a temp file and renamed into place only after r reaches EOF, so
// a failed decryption leaves nothing behind (R8.6).
func writeOut(dest string, stdout io.Writer, r io.Reader) error {
	if dest == "" || dest == "-" {
		_, err := io.Copy(stdout, r)
		return copyErr(err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".repass-*")
	if err != nil {
		return err
	}
	_, err = io.Copy(tmp, r)
	err = copyErr(err)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), dest)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

// copyErr labels a failed decrypting copy, except a stall, which is the
// server's fault rather than the data's.
func copyErr(err error) error {
	if err == nil || errors.Is(err, errStalled) {
		return err
	}
	return fmt.Errorf("decrypt: %w", err)
}
