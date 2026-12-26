// Command repass sends and opens repass secrets from the terminal. Everything
// is encrypted and decrypted locally; the server sees only ciphertext.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"golang.org/x/term"

	"repass/internal/api/limits"
	"repass/internal/envelope"
)

const usage = `Usage:
  repass send [FILE|-] [--expiry 1d] [--keep] [--password] [--split]
              [--status-file PATH | --no-status]
      Encrypts FILE, or text from stdin, and prints the link (and, with --split,
      the key on a second line). The private status link goes to stderr, to a new
      file only you can read (--status-file), or nowhere (--no-status).
  repass get <link|-> [--key KEY] [--password] [-o PATH] [--stream]
      Opens a link, or with - the link on stdin, which keeps it out of the shell
      history. Text goes to stdout; a file is saved under its own name in the
      current directory (never overwriting), or to PATH (- for stdout).
      A file is written to PATH or stdout only once fully verified. With -o -,
      --stream writes it as it decrypts: check the exit status before using it.

Environment:
  REPASS_URL    server for send, e.g. https://repass.example.com
  REPASS_TOKEN  API token, sent as a bearer token when creating
`

const retries = 3 // per request, after the first attempt

var retryDelay = time.Second // doubled after each retry

// stallTimeout aborts a request when no bytes move for this long: nothing of
// the request body sent, no response, or nothing of the response body
// received. It bounds a hung server without capping slow, large transfers.
var stallTimeout = time.Minute

var (
	errStalled         = errors.New("the server stopped responding")
	errInvalidResponse = errors.New("the server sent an invalid response")
)

var b64 = base64.RawURLEncoding

// env is what the command reads and writes; tests replace it.
type env struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	getenv         func(string) string
	prompt         func(label string) (string, error) // reads a password without echo
	ask            func(label string) (string, error) // reads a line; nil without a terminal
	client         *http.Client
}

func main() {
	e := &env{
		stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr,
		getenv: os.Getenv, prompt: promptTTY, client: http.DefaultClient,
	}
	if isTerminal(os.Stderr) { // otherwise nobody may be there to answer
		e.ask = askTTY
	}
	os.Exit(run(context.Background(), os.Args[1:], e))
}

// askTTY reads a line from the terminal.
func askTTY(label string) (string, error) {
	in, out, err := openTTY()
	if err != nil {
		return "", err
	}
	defer in.Close()
	defer out.Close()
	// Ctrl-C ends the prompt rather than the process, so temp files get removed.
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(interrupt)
	fmt.Fprint(out, label)
	var line string
	done := make(chan error, 1)
	go func() {
		var err error
		line, err = bufio.NewReader(io.LimitReader(in, 4096)).ReadString('\n')
		done <- err
	}()
	select {
	case err := <-done:
		return strings.TrimRight(line, "\r\n"), err
	case <-interrupt:
		fmt.Fprintln(out)
		return "", errors.New("interrupted")
	}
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
		if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
			return nil, err
		} else if err != nil {
			// The flag package's error repeats the argument, which may be a secret.
			return nil, errors.New("unknown option or bad option value")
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
	fs.SetOutput(io.Discard) // see parseArgs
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
		return 0, errors.New("invalid expiry (use e.g. 1h, 1d, 1w, 90m)")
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
	noStatus := fs.Bool("no-status", false, "don't output the private status link")
	var statusPath *string
	fs.Func("status-file", "write the private status link to this new file", func(s string) error {
		statusPath = &s
		return nil
	})
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return errors.New("send takes at most one FILE")
	}
	if *noStatus && statusPath != nil {
		return errors.New("use either --status-file or --no-status")
	}
	expiresIn, err := parseExpiry(*expiry)
	if err != nil {
		return err
	}
	base := strings.TrimRight(e.getenv("REPASS_URL"), "/")
	if base == "" {
		return errors.New("set REPASS_URL to the server address")
	}
	if u, err := url.Parse(base); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("REPASS_URL must be a full address, such as https://repass.example.com")
	}
	if strings.ContainsFunc(e.getenv("REPASS_TOKEN"), unicode.IsControl) {
		return errors.New("REPASS_TOKEN contains a line break or control character")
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
			return fmt.Errorf("can't open FILE: %w", pathless(err))
		}
		defer file.Close()
		st, err := file.Stat()
		if err != nil {
			return pathless(err)
		}
		if !st.Mode().IsRegular() {
			return errors.New("FILE is not a regular file")
		}
		fileSize = st.Size()
		name := filepath.Base(pos[0])
		meta = fileMeta{K: "file", Name: name, Type: mime.TypeByExtension(filepath.Ext(name)), Size: fileSize}
	} else {
		if isTerminal(e.stdin) {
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
	// From here an interrupt cancels ctx, so that the status file and the secret get removed.
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Create the status file first: once the secret exists it is too late to fail.
	var statusFile *os.File
	if statusPath != nil {
		if statusFile, err = os.OpenFile(*statusPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err != nil {
			return fmt.Errorf("can't create the status file: %w", pathless(err))
		}
		defer func() {
			if statusFile != nil { // not completed
				discard(&tempFile{File: statusFile})
			}
		}()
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
	if !validToken(created.ID) || !validToken(created.StatusToken) {
		return errInvalidResponse
	}
	secretPath := base + "/api/secrets/" + created.ID
	// burn drops a secret that can't be completed now rather than at the sweep,
	// even after an interrupt.
	burn := func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		call(ctx, e.client, "DELETE", secretPath, map[string]string{"X-Status-Token": created.StatusToken}, nil, nil)
	}
	if file != nil {
		if !validToken(created.UploadToken) {
			burn()
			return errInvalidResponse
		}
		if err := upload(ctx, e.client, secretPath, created.UploadToken, ks, file); err != nil {
			burn()
			return fmt.Errorf("upload: %w", err)
		}
	}

	status := fmt.Sprintf("%s/status/%s#%s\n", base, created.ID, created.StatusToken)
	if statusFile != nil {
		_, err := io.WriteString(statusFile, status)
		if cerr := closeStatus(statusFile); err == nil {
			err = cerr
		}
		if err != nil {
			burn()
			return fmt.Errorf("write the status file: %w; the secret was not shared", pathless(err))
		}
	}
	if ctx.Err() != nil {
		burn()
		return context.Cause(ctx)
	}
	statusFile = nil // completed
	stop()           // nothing is left to clean up, so let an interrupt end a blocked write
	sep := "#"
	if *split {
		sep = "\n"
	}
	_, err = fmt.Fprintf(toStdout(e), "%s/s/%s%s%s\n", base, created.ID, sep, key)
	if statusPath == nil && !*noStatus {
		fmt.Fprintf(e.stderr, "Private status link: %s", status)
	}
	return err
}

// validToken reports whether s, an id or token from the server, is safe to put
// in links and headers.
func validToken(s string) bool {
	return s != "" && len(s) <= 256 && !strings.ContainsFunc(s, func(c rune) bool {
		return (c < '0' || c > '9') && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && c != '-' && c != '_'
	})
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
		pw.CloseWithError(pathless(err))
	}()
	defer pr.Close()
	auth := map[string]string{"Authorization": "Upload " + token}
	for part := 0; ; part++ {
		// A fresh buffer per part: after an error response the transport may
		// still be reading the previous part's body.
		buf := make([]byte, limits.MaxPartBytes())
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

// withRetry retries network errors and 5xx responses, not invalid ones. landed tells whether a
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
		if !transient || errors.Is(err, errInvalidResponse) || attempt >= retries || ctx.Err() != nil {
			return err
		}
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return context.Cause(ctx)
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
	if !knownCode(e.code) {
		return fmt.Sprintf("server returned %d", e.status)
	}
	return fmt.Sprintf("server returned %d %s", e.status, e.code)
}

// knownCode reports whether code is one of the API's error codes; a broken
// server or proxy could send anything, such as the request's own URL.
func knownCode(code string) bool {
	switch code {
	case "already_answered", "auth_required", "bad_request", "cross_origin", "internal",
		"invalid_expiry", "invalid_meta", "invalid_token", "invalid_verifier", "not_found",
		"out_of_order", "rate_limited", "size_mismatch", "too_large", "wrong_key", "wrong_password":
		return true
	}
	return false
}

// call sends a request; body []byte goes raw, anything else as JSON. A 2xx JSON
// response is decoded into out when it is non-nil; otherwise only a 204 is valid.
func call(ctx context.Context, c *http.Client, method, u string, headers map[string]string, body, out any) error {
	res, err := do(ctx, c, method, u, headers, body)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if out == nil {
		if res.StatusCode != http.StatusNoContent {
			return errInvalidResponse
		}
		return nil
	}
	err = json.NewDecoder(res.Body).Decode(out)
	if err != nil && !errors.Is(err, errStalled) && ctx.Err() == nil {
		return errInvalidResponse
	}
	return err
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
		err = stalled(ctx, err)
		stop()
		return nil, transportError(err)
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

// stalled replaces err with the reason ctx was cancelled, if it was: the stall
// timer or an interrupt.
func stalled(ctx context.Context, err error) error {
	cause := context.Cause(ctx)
	if errors.Is(cause, errStalled) {
		return fmt.Errorf("%w (nothing for %s)", errStalled, stallTimeout)
	}
	if cause != nil {
		return cause
	}
	return err
}

// transportError strips the request URL, which holds the secret's id, from an
// http.Client error. Errors that may quote the response are replaced.
func transportError(err error) error {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err
	}
	var oe *net.OpError
	var ce *tls.CertificateVerificationError
	switch {
	case errors.As(ue.Err, &oe), errors.As(ue.Err, &ce), errors.Is(ue.Err, http.ErrSchemeMismatch):
		return ue.Err
	case errors.Is(ue.Err, io.EOF), errors.Is(ue.Err, io.ErrUnexpectedEOF):
		return errors.New("the server closed the connection")
	}
	return errors.New("the request failed: no valid response from the server")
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
