package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	env "repass/internal/envelope"
	"repass/internal/store"
)

// maxPart is the largest part body the server accepts: 64 sealed chunks plus the stream header.
const maxPart = 64*(env.ChunkSize+16) + 8

// raw sends a request with an Authorization header (omitted when auth is "")
// and returns the recorder.
func (f *fixture) raw(t *testing.T, method, path, auth string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("%s %s: Cache-Control = %q", method, path, cc)
	}
	return rec
}

// wantRec checks a recorder's status and, when wantErr is set, its JSON error code.
func wantRec(t *testing.T, rec *httptest.ResponseRecorder, want int, wantErr string) {
	t.Helper()
	if rec.Code != want {
		t.Fatalf("status = %d %s, want %d", rec.Code, rec.Body.String(), want)
	}
	if wantErr == "" {
		return
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out["error"] != wantErr {
		t.Fatalf("body = %s, want error %q", rec.Body.String(), wantErr)
	}
}

func (f *fixture) putPart(t *testing.T, id, token string, part int, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	return f.raw(t, "PUT", fmt.Sprintf("/api/secrets/%s/file/%d", id, part), "Upload "+token, body)
}

func (f *fixture) complete(t *testing.T, id, token string) *httptest.ResponseRecorder {
	t.Helper()
	return f.raw(t, "POST", "/api/secrets/"+id+"/file/complete", "Upload "+token, nil)
}

func (f *fixture) download(t *testing.T, id, token string) *httptest.ResponseRecorder {
	t.Helper()
	return f.raw(t, "GET", "/api/secrets/"+id+"/file", "Download "+token, nil)
}

// createFile creates a file secret declaring size ciphertext bytes and returns its id and upload token.
func (f *fixture) createFile(t *testing.T, size int64, over map[string]any) (string, string) {
	t.Helper()
	if over == nil {
		over = map[string]any{}
	}
	over["file_size"] = size
	id, out := f.create(t, over)
	token, _ := out["upload_token"].(string)
	if token == "" {
		t.Fatalf("create returned no upload_token: %v", out)
	}
	return id, token
}

// uploadAll uploads ct in maxPart-sized parts and completes the upload.
func (f *fixture) uploadAll(t *testing.T, id, token string, ct []byte) {
	t.Helper()
	for part := 0; len(ct) > 0; part++ {
		n := min(maxPart, len(ct))
		wantRec(t, f.putPart(t, id, token, part, ct[:n]), http.StatusNoContent, "")
		ct = ct[n:]
	}
	wantRec(t, f.complete(t, id, token), http.StatusNoContent, "")
}

// scanData fails if any file under the data dir contains needle.
func scanData(t *testing.T, dir string, needle []byte, what string) {
	t.Helper()
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if bytes.Contains(b, needle) {
			t.Errorf("%s found in %s", what, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// R8.1 (API level) and R1.2: a real encrypted file round-trips through parts,
// and nothing stored contains the plaintext or the file name.
func TestFileRoundTripStoresOnlyCiphertext(t *testing.T) {
	f := newFixture(t, defaultCfg)
	k, _ := env.NewKey(rand.Reader, false)
	ks, _ := k.Derive(nil)
	name := "quarterly-payroll-export.csv"
	plain := bytes.Repeat([]byte("PLAINTEXT-MARKER-0123456789;"), (5<<20)/28) // ~5 MiB: two parts
	meta, err := ks.SealMeta(rand.Reader, fmt.Appendf(nil, `{"k":"file","name":%q,"type":"text/csv","size":%d,"note":"see attached"}`, name, len(plain)))
	if err != nil {
		t.Fatal(err)
	}
	var ct bytes.Buffer
	w, _ := ks.NewWriter(rand.Reader, &ct)
	w.Write(plain)
	w.Close()
	if int64(ct.Len()) != env.StreamSize(int64(len(plain))) {
		t.Fatalf("ciphertext %d bytes, StreamSize says %d", ct.Len(), env.StreamSize(int64(len(plain))))
	}

	id, out := f.create(t, map[string]any{
		"one_time": false, "file_size": ct.Len(), "meta": b64e.EncodeToString(meta),
		"verifier": b64e.EncodeToString(ks.Verifier[:]), "key_verifier": b64e.EncodeToString(ks.KeyVerifier[:]),
	})
	upload, _ := out["upload_token"].(string)
	statusToken, _ := out["status_token"].(string)
	if st := f.status(t, id, statusToken); st["state"] != "pending" || st["has_file"] != true {
		t.Fatalf("status before upload = %v", st)
	}
	f.uploadAll(t, id, upload, ct.Bytes())
	if st := f.status(t, id, statusToken); st["state"] != "available" {
		t.Fatalf("status after upload = %v", st)
	}

	code, opened := f.openWith(t, id, b64e.EncodeToString(ks.KeyVerifier[:]), b64e.EncodeToString(ks.Verifier[:]))
	wantCode(t, code, opened, http.StatusOK, "")
	if opened["file_size"] != float64(ct.Len()) {
		t.Fatalf("open file_size = %v, want %d", opened["file_size"], ct.Len())
	}
	rec := f.download(t, id, opened["download_token"].(string))
	wantRec(t, rec, http.StatusOK, "")
	if ctype := rec.Header().Get("Content-Type"); ctype != "application/octet-stream" {
		t.Errorf("download Content-Type = %q", ctype)
	}
	r, _ := ks.NewReader(rec.Body)
	got, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("decrypted download differs (err %v)", err)
	}

	scanData(t, f.dir, []byte("PLAINTEXT-MARKER"), "plaintext")
	scanData(t, f.dir, []byte(name), "file name")
}

// R8.2: a declared size over the limit is 413 at create time.
func TestFileTooLargeAtCreate(t *testing.T) {
	cfg := defaultCfg
	cfg.MaxFileBytes = 1000
	f := newFixture(t, cfg)
	code, out := f.do(t, "POST", "/api/secrets", createBody(map[string]any{"file_size": env.StreamSize(1000) + 1}))
	wantCode(t, code, out, http.StatusRequestEntityTooLarge, "too_large")
	f.createFile(t, env.StreamSize(1000), nil)
	f.createFile(t, env.StreamSize(0), nil)
	for _, size := range []any{env.StreamSize(0) - 1, -1, "10", 1.5} {
		code, out = f.do(t, "POST", "/api/secrets", createBody(map[string]any{"file_size": size}))
		wantCode(t, code, out, http.StatusBadRequest, "")
	}
}

// R8.2: parts past the declared size are 413, and the rejected part changes nothing.
func TestPartsBeyondDeclaredSize(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, token := f.createFile(t, 100, nil)
	wantRec(t, f.putPart(t, id, token, 0, randBytes(101)), http.StatusRequestEntityTooLarge, "too_large")
	wantRec(t, f.putPart(t, id, token, 0, randBytes(60)), http.StatusNoContent, "")
	wantRec(t, f.putPart(t, id, token, 1, randBytes(41)), http.StatusRequestEntityTooLarge, "too_large")
	wantRec(t, f.putPart(t, id, token, 1, randBytes(40)), http.StatusNoContent, "")
	wantRec(t, f.complete(t, id, token), http.StatusNoContent, "")
}

// A single part may hold at most 64 chunks (plus the header).
func TestPartBodyLimit(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, token := f.createFile(t, 3*maxPart, nil)
	wantRec(t, f.putPart(t, id, token, 0, randBytes(maxPart+1)), http.StatusRequestEntityTooLarge, "too_large")
	wantRec(t, f.putPart(t, id, token, 0, randBytes(maxPart)), http.StatusNoContent, "")
}

// R8.3: an out-of-sequence part is 409; complete with a size mismatch is 400.
func TestPartOrderAndCompleteSize(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, token := f.createFile(t, 100, nil)
	wantRec(t, f.putPart(t, id, token, 1, randBytes(10)), http.StatusConflict, "out_of_order")
	wantRec(t, f.putPart(t, id, token, 0, randBytes(10)), http.StatusNoContent, "")
	wantRec(t, f.putPart(t, id, token, 0, randBytes(10)), http.StatusConflict, "out_of_order")
	wantRec(t, f.complete(t, id, token), http.StatusBadRequest, "size_mismatch")
	for _, part := range []string{"x", "-1", "1.0", "99999999999999999999"} {
		wantRec(t, f.raw(t, "PUT", "/api/secrets/"+id+"/file/"+part, "Upload "+token, randBytes(10)), http.StatusBadRequest, "bad_request")
	}
}

// Upload endpoints need the upload token; text secrets have none.
func TestUploadNeedsToken(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, token := f.createFile(t, 100, nil)
	for _, auth := range []string{"", "Upload ", "Upload wrong", "Bearer " + token, token} {
		wantRec(t, f.raw(t, "PUT", "/api/secrets/"+id+"/file/0", auth, randBytes(10)), http.StatusNotFound, "not_found")
		wantRec(t, f.raw(t, "POST", "/api/secrets/"+id+"/file/complete", auth, nil), http.StatusNotFound, "not_found")
	}
	textID, out := f.create(t, nil)
	if _, ok := out["upload_token"]; ok {
		t.Errorf("text secret got an upload_token: %v", out)
	}
	wantRec(t, f.putPart(t, textID, token, 0, randBytes(10)), http.StatusNotFound, "not_found")
}

// R8.4: a pending upload can't be opened, and stops accepting parts after an hour.
func TestPendingUpload(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, token := f.createFile(t, 100, map[string]any{"expires_in": 604800})
	wantRec(t, f.putPart(t, id, token, 0, randBytes(50)), http.StatusNoContent, "")
	code, out := f.open(t, id, verifier)
	wantCode(t, code, out, http.StatusNotFound, "not_found")
	f.clock.add(time.Hour)
	wantRec(t, f.putPart(t, id, token, 1, randBytes(50)), http.StatusNotFound, "not_found")
	wantRec(t, f.complete(t, id, token), http.StatusNotFound, "not_found")
}

// uploadedFile creates and fully uploads a file secret of n random bytes.
func (f *fixture) uploadedFile(t *testing.T, n int, oneTime bool) (string, []byte) {
	t.Helper()
	ct := randBytes(n)
	id, token := f.createFile(t, int64(n), map[string]any{"one_time": oneTime})
	f.uploadAll(t, id, token, ct)
	return id, ct
}

func (f *fixture) downloadToken(t *testing.T, id string) string {
	t.Helper()
	code, out := f.open(t, id, verifier)
	wantCode(t, code, out, http.StatusOK, "")
	tok, _ := out["download_token"].(string)
	if tok == "" {
		t.Fatalf("open returned no download_token: %v", out)
	}
	return tok
}

// R8.5: a one-time file downloads once.
func TestOneTimeFileDownloadsOnce(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, ct := f.uploadedFile(t, 1000, true)
	tok := f.downloadToken(t, id)
	rec := f.download(t, id, tok)
	wantRec(t, rec, http.StatusOK, "")
	if !bytes.Equal(rec.Body.Bytes(), ct) {
		t.Fatal("download differs from upload")
	}
	wantRec(t, f.download(t, id, tok), http.StatusNotFound, "not_found")
	code, out := f.open(t, id, verifier)
	wantCode(t, code, out, http.StatusNotFound, "not_found")
}

// captureLog collects what is logged during the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(old) })
	return &buf
}

// A file sent in full is a good download even if deleting it then fails: the
// failure is only logged, without the raw id, and the token is spent.
func TestDownloadSucceedsWhenCleanupFails(t *testing.T) {
	cases := map[string]func(t *testing.T, f *fixture, id string){
		"remove": func(t *testing.T, f *fixture, id string) { f.blockFiles(t, id) },
		"sync": func(t *testing.T, f *fixture, _ string) {
			files := filepath.Join(f.dir, "files")
			if err := os.Chmod(files, 0o300); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(files, 0o700) })
			if d, err := os.Open(files); err == nil {
				d.Close()
				t.Skip("directory permissions are not enforced")
			}
		},
	}
	for name, breakCleanup := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, defaultCfg)
			id, ct := f.uploadedFile(t, 100_000, true)
			tok := f.downloadToken(t, id)
			breakCleanup(t, f, id)
			logged := captureLog(t)
			rec := f.download(t, id, tok)
			wantRec(t, rec, http.StatusOK, "")
			if !bytes.Equal(rec.Body.Bytes(), ct) {
				t.Fatal("download differs from upload")
			}
			if l := logged.String(); !strings.Contains(l, "api: download:") || strings.Contains(l, id) {
				t.Errorf("log = %q; want the failure without the id", l)
			}
			wantRec(t, f.download(t, id, tok), http.StatusNotFound, "not_found")
		})
	}
}

// writerFunc is a ResponseWriter with its own Write.
type writerFunc struct {
	http.ResponseWriter
	write func(p []byte) (int, error)
}

func (w writerFunc) Write(p []byte) (int, error) { return w.write(p) }

// A slow one-time download that can't be deleted is overdue from its end, or
// from the end of its token if that came first, not from its start.
func TestCleanupAgeCountsFromDownloadEnd(t *testing.T) {
	for _, tc := range []struct{ takes, eligible time.Duration }{
		{5 * time.Minute, 5 * time.Minute},
		{20 * time.Minute, store.DownloadTTL},
	} {
		t.Run(tc.takes.String(), func(t *testing.T) {
			f := newFixture(t, defaultCfg)
			id, _ := f.uploadedFile(t, 1000, true)
			tok := f.downloadToken(t, id)
			start := f.clock.now()
			f.blockFiles(t, id)
			captureLog(t)
			w := writerFunc{httptest.NewRecorder(), func(p []byte) (int, error) {
				f.clock.add(tc.takes)
				return len(p), nil
			}}
			req := httptest.NewRequest("GET", "/api/secrets/"+id+"/file", nil)
			req.Header.Set("Authorization", "Download "+tok)
			f.h.ServeHTTP(w, req)
			f.clock.add(time.Hour)
			now := f.clock.now()
			age, err := f.st.OldestCleanup(t.Context(), now)
			if want := now.Sub(start.Add(tc.eligible)); err != nil || age != want {
				t.Fatalf("age = %v, %v; want %v", age, err, want)
			}
		})
	}
}

// A download that breaks off, or whose token can't be revoked, aborts the
// connection and can be repeated.
func TestDownloadAbortsBeforeRevocation(t *testing.T) {
	for _, name := range []string{"write fails", "revocation fails"} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, defaultCfg)
			id, ct := f.uploadedFile(t, 1000, true)
			tok := f.downloadToken(t, id)
			captureLog(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			w := writerFunc{httptest.NewRecorder(), func(p []byte) (int, error) {
				if name == "write fails" {
					return 0, errors.New("connection lost")
				}
				cancel() // the database transaction after the copy fails
				return len(p), nil
			}}
			req := httptest.NewRequestWithContext(ctx, "GET", "/api/secrets/"+id+"/file", nil)
			req.Header.Set("Authorization", "Download "+tok)
			func() {
				defer func() {
					if p := recover(); p != http.ErrAbortHandler {
						t.Errorf("panic = %v, want ErrAbortHandler", p)
					}
				}()
				f.h.ServeHTTP(w, req)
			}()
			rec := f.download(t, id, tok)
			wantRec(t, rec, http.StatusOK, "")
			if !bytes.Equal(rec.Body.Bytes(), ct) {
				t.Fatal("repeated download differs from upload")
			}
		})
	}
}

// R8.5: a download token is valid for 15 minutes and only for its secret.
func TestDownloadToken(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, _ := f.uploadedFile(t, 1000, true)
	other, _ := f.uploadedFile(t, 1000, false)
	tok := f.downloadToken(t, id)
	for _, auth := range []string{"", "Download ", "Download wrong", "Upload " + tok, tok} {
		wantRec(t, f.raw(t, "GET", "/api/secrets/"+id+"/file", auth, nil), http.StatusNotFound, "not_found")
	}
	wantRec(t, f.download(t, other, tok), http.StatusNotFound, "not_found")
	f.clock.add(15 * time.Minute)
	wantRec(t, f.download(t, id, tok), http.StatusNotFound, "not_found")
}

// A text secret's open carries no file fields.
func TestTextOpenHasNoFileFields(t *testing.T) {
	f := newFixture(t, defaultCfg)
	id, _ := f.create(t, nil)
	code, out := f.open(t, id, verifier)
	wantCode(t, code, out, http.StatusOK, "")
	if _, ok := out["file_size"]; ok {
		t.Errorf("text open has file_size: %v", out)
	}
	if _, ok := out["download_token"]; ok {
		t.Errorf("text open has download_token: %v", out)
	}
}
