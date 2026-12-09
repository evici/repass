package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
)

var assets = fstest.MapFS{
	"index.html":       {Data: []byte("<html>index</html>")},
	"assets/app.js":    {Data: []byte("console.log(1)")},
	"site.webmanifest": {Data: []byte(`{"name":"repass"}`)},
}

func get(t *testing.T, path string) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	New(assets, http.NotFoundHandler(), http.NotFoundHandler()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	body, _ := io.ReadAll(rec.Result().Body)
	return rec.Code, string(body)
}

func TestHealthz(t *testing.T) {
	if code, _ := get(t, "/healthz"); code != http.StatusOK {
		t.Fatalf("GET /healthz = %d, want 200", code)
	}
}

func TestServesStaticAsset(t *testing.T) {
	code, body := get(t, "/assets/app.js")
	if code != http.StatusOK || body != "console.log(1)" {
		t.Fatalf("GET /assets/app.js = %d %q", code, body)
	}
}

func TestSPAFallback(t *testing.T) {
	for _, path := range []string{"/", "/s/abc", "/status/abc", "/r/abc/inbox"} {
		code, body := get(t, path)
		if code != http.StatusOK || body != "<html>index</html>" {
			t.Errorf("GET %s = %d %q, want index.html", path, code, body)
		}
	}
}

func TestUnknownAPIRouteIs404(t *testing.T) {
	if code, body := get(t, "/api/nope"); code != http.StatusNotFound || body == "<html>index</html>" {
		t.Fatalf("GET /api/nope = %d %q, want 404 without index", code, body)
	}
}

func TestAPIAndAuthRoutesGoToTheirHandlers(t *testing.T) {
	echo := func(name string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(name + ":" + r.URL.Path))
		})
	}
	for path, want := range map[string]string{"/api/secrets": "api:/api/secrets", "/auth/logout": "auth:/auth/logout"} {
		rec := httptest.NewRecorder()
		New(assets, echo("api"), echo("auth")).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, nil))
		if rec.Body.String() != want {
			t.Fatalf("POST %s = %q", path, rec.Body.String())
		}
	}
}

// Go's MIME table lacks .webmanifest, so it would go out as text/plain.
func TestWebManifestType(t *testing.T) {
	rec := httptest.NewRecorder()
	New(assets, http.NotFoundHandler(), http.NotFoundHandler()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/site.webmanifest", nil))
	if got := rec.Header().Get("Content-Type"); got != "application/manifest+json" {
		t.Fatalf("Content-Type = %q", got)
	}
}
