package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/term"

	"repass/internal/envelope"
)

var errTaken = errors.New("a file with that name already exists")

// link is replaced in tests, to act like a file system without hard links.
var link = os.Link

// closeStatus is replaced in tests, to interrupt while the status file is saved.
var closeStatus = (*os.File).Close

// output labels write failures, so they are told apart from bad input.
type output struct {
	w    io.Writer
	what string // such as "write to stdout"
}

type outputError struct {
	what string
	err  error
}

func (e *outputError) Error() string { return e.what + ": " + e.err.Error() }
func (e *outputError) Unwrap() error { return e.err }

func (o output) Write(p []byte) (int, error) {
	n, err := o.w.Write(p)
	if err == nil && n < len(p) {
		err = io.ErrShortWrite
	}
	if err != nil {
		err = &outputError{o.what, pathless(err)}
	}
	return n, err
}

func toStdout(e *env) output       { return output{e.stdout, "write to stdout"} }
func toFile(f io.Writer) output    { return output{f, "write the file"} }
func isOutputError(err error) bool { return errors.As(err, new(*outputError)) }

// ctxReader stops a local copy once ctx is cancelled.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if c.ctx.Err() != nil {
		return 0, context.Cause(c.ctx)
	}
	return c.r.Read(p)
}

// copyOut copies r to o until ctx is cancelled. A read error is labelled as a
// failed decryption only if it is one, rather than a stall or a lost connection.
func copyOut(ctx context.Context, o output, r io.Reader) error {
	_, err := io.Copy(o, ctxReader{ctx, r})
	switch {
	case err == nil, isOutputError(err), errors.Is(err, errStalled), ctx.Err() != nil:
		return err
	case errors.Is(err, envelope.ErrDecrypt), errors.Is(err, envelope.ErrMalformed):
		return fmt.Errorf("decrypt: %w", err)
	}
	return fmt.Errorf("read the file: %w", err)
}

// pathless drops the path from a file error. The path may be a link given in
// the wrong place, and errors end up in logs.
func pathless(err error) error {
	var pe *fs.PathError
	var le *os.LinkError
	switch {
	case errors.As(err, &pe):
		return pe.Err
	case errors.As(err, &le):
		return le.Err
	}
	return err
}

// tempFile is a file to remove when done.
type tempFile struct {
	*os.File
	gone bool // the name was removed or renamed, so it may now be someone else's
}

// newTemp creates a private temp file in dir; discard it when done.
func newTemp(dir string) (*tempFile, error) {
	f, err := os.CreateTemp(dir, ".repass-*") // mode 0600
	return &tempFile{File: f}, pathless(err)
}

// unlink removes the name of f, at most once.
func (f *tempFile) unlink() {
	if !f.gone {
		err := os.Remove(f.Name())
		f.gone = err == nil || errors.Is(err, fs.ErrNotExist)
	}
}

// discard closes and removes a temp file. It does nothing to one that is gone.
func discard(f *tempFile) {
	f.Close()
	f.unlink()
}

// tempFor checks that dest can be written and creates the temp file that
// publish later moves there.
func tempFor(dest string) (*tempFile, error) {
	st, err := os.Stat(dest)
	if err == nil && st.IsDir() {
		return nil, errors.New("the output path is a directory")
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("can't use the output path: %w", pathless(err))
	}
	f, err := newTemp(filepath.Dir(dest))
	if err != nil {
		return nil, fmt.Errorf("can't write to the output directory: %w", err)
	}
	return f, nil
}

// publish moves a complete temp file to dest. Without overwrite it returns
// errTaken if dest exists, even if it was created a moment ago.
func publish(ctx context.Context, tmp *tempFile, dest string, overwrite bool) error {
	if err := tmp.Close(); err != nil {
		return &outputError{"write the file", pathless(err)}
	}
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if !overwrite {
		// Unlike a rename, a hard link never replaces dest.
		err := link(tmp.Name(), dest)
		if err == nil {
			return nil
		}
		if errors.Is(err, fs.ErrExist) {
			return errTaken
		}
		return copyNew(ctx, tmp.Name(), dest) // no hard links here, such as on FAT
	}
	if err := os.Rename(tmp.Name(), dest); err != nil {
		return &outputError{"save the file", pathless(err)}
	}
	tmp.gone = true
	return nil
}

// copyNew copies the complete file src to dest, which must not exist. It only
// uses the descriptor that created dest: by now the name may be someone else's
// file, so on failure dest is emptied but not removed.
func copyNew(ctx context.Context, src, dest string) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("read the temporary file: %w", pathless(err))
	}
	defer in.Close()
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return errTaken
	}
	if err != nil {
		return &outputError{"save the file", pathless(err)}
	}
	err = copyOut(ctx, toFile(out), in)
	if err != nil {
		out.Truncate(0)
	}
	if cerr := out.Close(); err == nil && cerr != nil {
		err = &outputError{"write the file", pathless(cerr)}
	}
	if err != nil {
		return fmt.Errorf("%w; an empty or incomplete file was left at the output path", err)
	}
	return nil
}

// pickNew returns an unused path and its temp file: the sender's name, or, if
// problem is set or that name can't be used, one the user gives at the terminal.
func pickNew(e *env, name string, problem error) (string, *tempFile, error) {
	dest := safeName(name)
	if problem == nil && dest == "" {
		problem = errors.New("the sender's file name isn't safe to use")
	}
	for {
		if problem == nil {
			if _, err := os.Lstat(dest); err == nil {
				problem = errTaken
			} else {
				var tmp *tempFile
				if tmp, problem = tempFor(dest); problem == nil {
					return dest, tmp, nil
				}
			}
		}
		dest = ""
		if e.ask != nil {
			var err error
			if dest, err = e.ask(fmt.Sprintf("%v.\nSave %q as (empty to cancel): ", problem, name)); err != nil {
				dest = ""
			}
		}
		if dest == "" {
			return "", nil, fmt.Errorf("%w; nothing was saved. If the link still works, give another path with -o", problem)
		}
		problem = nil
	}
}

// saveNew writes r to tmp and publishes it as dest without overwriting. If
// dest was taken in the meantime, the user can pick another path. It returns
// the path used.
func saveNew(ctx context.Context, e *env, name, dest string, tmp *tempFile, r io.Reader) (string, error) {
	err := copyOut(ctx, toFile(tmp), r)
	if err == nil {
		err = publish(ctx, tmp, dest, false)
	}
	for err == errTaken {
		var next *tempFile
		if dest, next, err = pickNew(e, name, errTaken); err != nil {
			break
		}
		defer discard(next)
		// Copy, as the new path may be on another file system.
		var src *os.File
		if src, err = os.Open(tmp.Name()); err != nil {
			return "", pathless(err)
		}
		err = copyOut(ctx, toFile(next), src)
		src.Close()
		if err == nil {
			err = publish(ctx, next, dest, false)
		}
	}
	return dest, err
}

// replayVerified stages the ciphertext in tmp, decrypts all of it once to
// check it, and only then decrypts it to stdout. Memory use stays constant and
// no plaintext reaches the disk.
func replayVerified(ctx context.Context, e *env, ks envelope.Keys, tmp *tempFile, ciphertext io.Reader) error {
	pass := func(o output) error {
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			return pathless(err)
		}
		r, err := ks.NewReader(tmp)
		if err != nil {
			return fmt.Errorf("decrypt: %w", err)
		}
		return copyOut(ctx, o, r)
	}
	err := copyOut(ctx, output{tmp, "write the temporary file"}, ciphertext)
	if err == nil {
		err = pass(output{io.Discard, ""})
	}
	if err != nil {
		return fmt.Errorf("%w; nothing was written to stdout", err)
	}
	// Don't wait for a write that a full pipe blocks: the process is about to end.
	done := make(chan error, 1)
	go func() { done <- pass(toStdout(e)) }()
	select {
	case err = <-done:
	case <-ctx.Done():
		err = context.Cause(ctx)
	}
	return incomplete(err)
}

// incomplete warns that stdout may already hold part of the output.
func incomplete(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w; the output is incomplete", err)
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

// isTerminal reports whether f, a reader or writer, is a terminal.
func isTerminal(f any) bool {
	file, ok := f.(*os.File)
	return ok && term.IsTerminal(int(file.Fd()))
}
