package api

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
	"time"

	"repass/internal/server"
)

// liveServer serves f's API through the full server stack on a real listener
// whose ReadTimeout is short, as the production server's is relative to large bodies.
func liveServer(t *testing.T, f *fixture, readTimeout time.Duration) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(server.New(fstest.MapFS{"index.html": {Data: []byte("x")}}, f.h, http.NotFoundHandler()))
	srv.Config.ReadTimeout = readTimeout
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

// A download slower than the server's ReadTimeout still completes, and a
// one-time file is deleted afterwards.
func TestSlowDownloadOutlivesReadTimeout(t *testing.T) {
	f := newFixture(t, defaultCfg)
	srv := liveServer(t, f, 300*time.Millisecond)
	id, ct := f.uploadedFile(t, 16<<20, true)
	tok := f.downloadToken(t, id)

	req, _ := http.NewRequest("GET", srv.URL+"/api/secrets/"+id+"/file", nil)
	req.Header.Set("Authorization", "Download "+tok)
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	time.Sleep(time.Second) // the server's copy blocks on a full socket past its deadline
	got, err := io.ReadAll(res.Body)
	if err != nil || !bytes.Equal(got, ct) {
		t.Fatalf("download: %d of %d bytes, err %v", len(got), len(ct), err)
	}
	wantRec(t, f.download(t, id, tok), http.StatusNotFound, "not_found")
}

// slowReader yields the first half of data, pauses once, then yields the rest.
type slowReader struct {
	data   []byte
	pause  time.Duration
	paused bool
	sent   int
}

func (r *slowReader) Read(p []byte) (int, error) {
	if r.sent == len(r.data) {
		return 0, io.EOF
	}
	if !r.paused && r.sent >= len(r.data)/2 {
		time.Sleep(r.pause)
		r.paused = true
	}
	end := len(r.data)
	if !r.paused {
		end = len(r.data) / 2
	}
	n := copy(p, r.data[r.sent:end])
	r.sent += n
	return n, nil
}

// A part body slower than the server's ReadTimeout is still accepted.
func TestSlowPartOutlivesReadTimeout(t *testing.T) {
	f := newFixture(t, defaultCfg)
	srv := liveServer(t, f, 300*time.Millisecond)
	id, token := f.createFile(t, 1<<20, nil)
	req, _ := http.NewRequest("PUT", srv.URL+"/api/secrets/"+id+"/file/0", &slowReader{data: randBytes(1 << 20), pause: 600 * time.Millisecond})
	req.ContentLength = 1 << 20
	req.Header.Set("Authorization", "Upload "+token)
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("slow part = %d, want 204", res.StatusCode)
	}
}
