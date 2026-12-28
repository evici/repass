package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"repass/internal/envelope"
)

// maxLink bounds a link read from stdin; real ones are far shorter.
const maxLink = 8192

// readLink reads a link from the first line of stdin.
func readLink(e *env) (string, error) {
	if isTerminal(e.stdin) {
		fmt.Fprintln(e.stderr, "Paste the link, then press Enter.")
	}
	line, err := bufio.NewReader(io.LimitReader(e.stdin, maxLink+1)).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", pathless(err)
	}
	if len(line) > maxLink {
		return "", errors.New("the link on stdin is too long")
	}
	if line = strings.TrimSpace(line); line == "" {
		return "", errors.New("no link on stdin")
	}
	return line, nil
}

// parseLink splits a secret link into the secret's API URL and the key, which
// is empty in a link sent without one.
func parseLink(s string) (api, key string, err error) {
	link, err := url.Parse(s)
	if err == nil && (link.Scheme == "https" || link.Scheme == "http") && link.Host != "" {
		id, found := strings.CutPrefix(link.EscapedPath(), "/s/")
		if found && id != "" && !strings.Contains(id, "/") {
			return link.Scheme + "://" + link.Host + "/api/secrets/" + id, link.Fragment, nil
		}
	}
	return "", "", errors.New("that is not a secret link") // not repeated: it may hold a key
}

func get(ctx context.Context, args []string, e *env) error {
	fs := newFlags("get", e)
	keyFlag := fs.String("key", "", "the key, for a link sent without one")
	fs.Bool("password", false, "prompt for the password (also done when the key requires one)")
	var outPath *string
	fs.Func("o", "write to PATH (- for stdout) instead of the default", func(s string) error {
		outPath = &s
		return nil
	})
	stream := fs.Bool("stream", false, "with -o -, write to stdout before the whole file is verified")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("get takes one link")
	}
	var dest string // empty until the sender's name is known
	if outPath != nil {
		if dest = *outPath; dest == "" {
			return errors.New("-o needs a path")
		}
	}
	// Decided here only: a sender or a prompt can also name a file "-".
	useStdout := dest == "-"
	if *stream && !useStdout {
		return errors.New("--stream only works with -o -")
	}
	rawLink := pos[0]
	if rawLink == "-" {
		if rawLink, err = readLink(e); err != nil {
			return err
		}
	}
	secretPath, keyString, err := parseLink(rawLink)
	if err != nil {
		return err
	}
	if *keyFlag != "" {
		keyString = *keyFlag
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

	// An interrupt cancels ctx, so that temp files get removed. --stream has none.
	uncaught, stop := ctx, func() {}
	if !*stream {
		ctx, stop = signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	}
	defer stop()

	// Opening may consume the secret, so first make sure the output can be written.
	var tmp *tempFile
	switch {
	case dest == "" || *stream:
	case useStdout:
		if tmp, err = newTemp(""); err != nil {
			return fmt.Errorf("can't create a temporary file (set TMPDIR, or use --stream): %w", err)
		}
		tmp.unlink() // where the OS allows it, so not even a crash leaves the file
	default:
		if tmp, err = tempFor(dest); err != nil {
			return err
		}
	}
	if tmp != nil {
		defer discard(tmp)
	}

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
	if opened.Meta == "" {
		return errInvalidResponse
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
		if dest != "" && !useStdout {
			if err := copyOut(ctx, toFile(tmp), strings.NewReader(text)); err != nil {
				return err
			}
			return publish(ctx, tmp, dest, true)
		}
		if isTerminal(e.stdout) {
			text = printable(text) // piped or saved output stays byte-exact
		}
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		// Nothing is left to clean up, so let an interrupt end a blocked write.
		if tmp != nil {
			discard(tmp)
		}
		stop()
		return copyOut(uncaught, toStdout(e), strings.NewReader(text))
	case meta.K == "file":
		if !validToken(opened.DownloadToken) {
			return errInvalidResponse
		}
	default:
		return errors.New("the secret was opened but its contents aren't understood by this version")
	}

	inferred := dest == ""
	if inferred {
		// Settle the name before the download, while the grant from this open is unused.
		if dest, tmp, err = pickNew(e, meta.Name, nil); err != nil {
			return err
		}
		defer discard(tmp)
	}
	res, err := do(ctx, e.client, "GET", secretPath+"/file", map[string]string{"Authorization": "Download " + opened.DownloadToken}, nil)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if useStdout && !*stream {
		err = replayVerified(ctx, e, ks, tmp, res.Body)
	} else {
		r, rerr := ks.NewReader(res.Body)
		if rerr != nil {
			return fmt.Errorf("decrypt: %w", rerr)
		}
		switch {
		case *stream:
			err = incomplete(copyOut(ctx, toStdout(e), r))
		case inferred:
			dest, err = saveNew(ctx, e, meta.Name, dest, tmp, r)
		default:
			if err = copyOut(ctx, toFile(tmp), r); err == nil {
				err = publish(ctx, tmp, dest, true)
			}
		}
	}
	if err != nil {
		return err
	}
	// The output is complete: clean up now, so an interrupt can end a blocked stderr.
	if tmp != nil {
		discard(tmp)
	}
	stop()
	if meta.Note != "" {
		fmt.Fprintf(e.stderr, "Note: %s\n", printable(meta.Note))
	}
	if !useStdout {
		fmt.Fprintf(e.stderr, "Saved %s\n", dest)
	}
	return nil
}
