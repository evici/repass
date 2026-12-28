package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"repass/internal/auth/oidctest"
	"repass/internal/events"
	"repass/internal/store"
)

// stack is the full server handler (as main builds it) with a mock OIDC provider.
type stack struct {
	url    string
	idp    *oidctest.Provider
	mu     sync.Mutex
	now    time.Time
	client *http.Client
	st     *store.SQLite
	audit  syncBuffer         // the audit log
	emit   func(events.Event) // writes to audit
}

func (s *stack) clock() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.now
}

func (s *stack) advance(d time.Duration) {
	s.mu.Lock()
	s.now = s.now.Add(d)
	s.mu.Unlock()
}

const ciToken = "ci-secret-0123456789abcdefghijklmnop"

// newStack starts the server with OIDC and a "ci" API token, plus extra flags.
// $SELF in a flag stands for the server's own URL.
func newStack(t *testing.T, flags ...string) *stack {
	t.Helper()
	idp := oidctest.New()
	idpSrv := httptest.NewServer(idp)
	t.Cleanup(idpSrv.Close)
	var h http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)
	s := &stack{url: srv.URL, idp: idp, now: time.Now(), client: &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	args := []string{"--public-url", srv.URL, "--oidc-issuer", idpSrv.URL, "--oidc-client-id", "repass",
		"--oidc-client-secret", "shh", "--api-token", "ci:" + ciToken + ",deploy:deploy-secret-0123456789abcdefghijk"}
	for _, f := range flags {
		args = append(args, strings.ReplaceAll(f, "$SELF", srv.URL))
	}
	cfg, err := parseConfig(args, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	s.st, s.emit = st, newEmitter(s.clock, events.Audit(&s.audit), nil)
	startMailer(t.Context(), &cfg)
	if h, err = newHandler(cfg, st, fstest.MapFS{"index.html": {Data: []byte("spa")}}, s.clock, s.emit); err != nil {
		t.Fatal(err)
	}
	return s
}

// do sends a request; hdr holds header name/value pairs. The body is JSON-encoded unless nil.
func (s *stack) do(t *testing.T, method, path string, body any, hdr ...string) (*http.Response, map[string]any) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, s.url+path, r)
	for i := 0; i < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

// cookie returns the response's cookie name, with or without the __Host- prefix
// that an https public URL adds.
func cookie(resp *http.Response, name string) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == name || c.Name == "__Host-"+name {
			return c
		}
	}
	return nil
}

// login runs the browser side of the OIDC flow and returns the callback response.
// tamper, if set, edits the login cookie before the callback.
func (s *stack) login(t *testing.T, tamper func(*http.Cookie)) *http.Response {
	t.Helper()
	start, _ := s.do(t, "GET", "/auth/login", nil)
	if start.StatusCode != http.StatusFound {
		t.Fatalf("GET /auth/login = %d", start.StatusCode)
	}
	lc := cookie(start, "repass_login")
	if lc == nil || !lc.HttpOnly || lc.SameSite != http.SameSiteLaxMode {
		t.Fatalf("login cookie = %+v", lc)
	}
	authz, err := s.client.Get(start.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	authz.Body.Close()
	back, _ := url.Parse(authz.Header.Get("Location"))
	if tamper != nil {
		tamper(lc)
	}
	resp, _ := s.do(t, "GET", back.Path+"?"+back.RawQuery, nil, "Cookie", lc.Name+"="+lc.Value)
	return resp
}

// session logs in and returns the session cookie header value.
func (s *stack) session(t *testing.T) string {
	t.Helper()
	resp := s.login(t, nil)
	c := cookie(resp, "repass_session")
	if resp.StatusCode != http.StatusFound || c == nil {
		t.Fatalf("callback = %d, session cookie %v", resp.StatusCode, c)
	}
	return c.Name + "=" + c.Value
}

func (s *stack) user(t *testing.T, hdr ...string) any {
	t.Helper()
	_, out := s.do(t, "GET", "/api/config", nil, hdr...)
	return out["auth"].(map[string]any)["user"]
}

var b64 = base64.RawURLEncoding

func bytesOf(c byte, n int) string { return b64.EncodeToString(bytes.Repeat([]byte{c}, n)) }

// secretBody is a structurally valid create body; the server can't tell it from real ciphertext.
func secretBody() map[string]any {
	return map[string]any{"expires_in": 3600, "meta": b64.EncodeToString(append([]byte{1, 0}, make([]byte, 300)...)),
		"verifier": bytesOf('v', 32), "key_verifier": bytesOf('k', 32)}
}

func requestBody() map[string]any {
	return map[string]any{"expires_in": 3600, "respond_proof": bytesOf('p', 32)}
}

func TestLoginCreatesTwelveHourSession(t *testing.T) {
	s := newStack(t, "--public-url", "https://secrets.example.com")
	resp := s.login(t, nil)
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/" {
		t.Fatalf("callback = %d → %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	c := cookie(resp, "repass_session")
	if c == nil || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.MaxAge != 12*3600 {
		t.Fatalf("session cookie = %+v", c) // R11.4
	}
	// __Host- cookies can't be set by a sibling subdomain, so nobody can plant
	// their own session or login attempt in the victim's browser.
	if c.Name != "__Host-repass_session" || c.Domain != "" {
		t.Fatalf("session cookie name %q, domain %q", c.Name, c.Domain)
	}
	if lc := cookie(resp, "repass_login"); lc == nil || lc.Name != "__Host-repass_login" || lc.MaxAge >= 0 {
		t.Fatalf("login cookie not cleared: %+v", lc)
	}
	sess := c.Name + "=" + c.Value
	if u := s.user(t, "Cookie", sess); u != "user@example.com" {
		t.Fatalf("user = %v", u)
	}
	if u := s.user(t, "Cookie", "repass_session="+c.Value); u != nil { // an unprefixed cookie could be planted
		t.Fatalf("user from unprefixed cookie = %v", u)
	}
	s.advance(12*time.Hour - time.Second)
	if u := s.user(t, "Cookie", sess); u != "user@example.com" {
		t.Fatalf("user before 12h = %v", u)
	}
	s.advance(time.Second)
	if u := s.user(t, "Cookie", sess); u != nil {
		t.Fatalf("user after 12h = %v", u)
	}
}

func TestLogout(t *testing.T) {
	s := newStack(t)
	sess := s.session(t)
	resp, _ := s.do(t, "POST", "/auth/logout", nil, "Cookie", sess, "Origin", s.url)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("logout = %d", resp.StatusCode)
	}
	if c := cookie(resp, "repass_session"); c == nil || c.Name != "repass_session" || c.MaxAge >= 0 {
		t.Fatalf("session cookie not cleared: %+v", c) // http:// has no Secure cookies, so no __Host- prefix
	}
	if u := s.user(t, "Cookie", sess); u != nil { // the old cookie no longer works
		t.Fatalf("user after logout = %v", u)
	}
}

func TestConfigReportsAuthState(t *testing.T) {
	s := newStack(t, "--require-auth")
	_, out := s.do(t, "GET", "/api/config", nil)
	a := out["auth"].(map[string]any)
	if a["required"] != true || a["login"] != true || a["user"] != nil {
		t.Fatalf("auth = %v", a)
	}
	s2 := newStack(t, "--oidc-issuer", "") // no OIDC
	_, out = s2.do(t, "GET", "/api/config", nil)
	if a := out["auth"].(map[string]any); a["login"] != false || a["required"] != false {
		t.Fatalf("auth without OIDC = %v", a)
	}
	if resp, _ := s2.do(t, "GET", "/auth/login", nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("login without OIDC = %d", resp.StatusCode)
	}
}

// R11.3
func TestLoginChecksEmail(t *testing.T) {
	cases := []struct {
		name   string
		flags  []string
		claims map[string]any
		want   int
	}{
		{"allowed domain", []string{"--oidc-allowed-domains", "example.com, corp.example"}, map[string]any{"email": "Ana@Corp.Example"}, http.StatusFound},
		{"other domain", []string{"--oidc-allowed-domains", "example.com"}, map[string]any{"email": "ana@evil.example"}, http.StatusForbidden},
		{"subdomain", []string{"--oidc-allowed-domains", "example.com"}, map[string]any{"email": "ana@x.example.com"}, http.StatusForbidden},
		// strings.ToLower maps the Kelvin sign U+212A to "k"; the domain match must not.
		{"Unicode look-alike", []string{"--oidc-allowed-domains", "kaist.example"}, map[string]any{"email": "ana@\u212Aaist.example"}, http.StatusForbidden},
		{"unverified", nil, map[string]any{"email_verified": false}, http.StatusForbidden},
		{"verified claim missing", nil, map[string]any{"email_verified": nil}, http.StatusForbidden},
		{"no email", nil, map[string]any{"email": nil}, http.StatusForbidden},
		{"not an email", nil, map[string]any{"email": "ana"}, http.StatusForbidden},
		{"custom claim", []string{"--oidc-email-claim", "preferred_username", "--oidc-allowed-domains", "corp.example"},
			map[string]any{"preferred_username": "ana@corp.example", "email": nil, "email_verified": nil}, http.StatusFound},
		{"custom claim, other domain", []string{"--oidc-email-claim", "preferred_username", "--oidc-allowed-domains", "corp.example"},
			map[string]any{"preferred_username": "ana@example.com"}, http.StatusForbidden},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newStack(t, c.flags...)
			s.idp.SetClaims(c.claims)
			resp := s.login(t, nil)
			sc := cookie(resp, "repass_session")
			if resp.StatusCode != c.want || (sc != nil && sc.MaxAge > 0) != (c.want == http.StatusFound) {
				t.Fatalf("callback = %d, session cookie %v; want %d", resp.StatusCode, sc, c.want)
			}
		})
	}
}

// flip changes the first character of s.
func flip(s string) string {
	if s[0] == 'A' {
		return "B" + s[1:]
	}
	return "A" + s[1:]
}

func TestCallbackChecksStateAndNonce(t *testing.T) {
	s := newStack(t)
	for name, tamper := range map[string]func(*http.Cookie){
		"no login cookie": func(c *http.Cookie) { c.Name = "other" },
		"wrong state":     func(c *http.Cookie) { c.Value = flip(c.Value) },
		"wrong nonce": func(c *http.Cookie) {
			p := strings.Split(c.Value, ".")
			p[1] = flip(p[1])
			c.Value = strings.Join(p, ".")
		},
		"wrong PKCE verifier": func(c *http.Cookie) {
			p := strings.Split(c.Value, ".")
			p[2] = flip(p[2])
			c.Value = strings.Join(p, ".")
		},
	} {
		before := strings.Count(s.audit.String(), `"reason":"login_rejected"`)
		resp := s.login(t, tamper)
		if resp.StatusCode == http.StatusFound || cookie(resp, "repass_session") != nil {
			t.Errorf("%s: callback = %d, want a failure without a session", name, resp.StatusCode)
		}
		if n := strings.Count(s.audit.String(), `"reason":"login_rejected"`) - before; n != 1 {
			t.Errorf("%s: %d login_rejected events, want 1", name, n)
		}
	}
}

// R11.1
func TestCreateIsOpenWithoutRequireAuth(t *testing.T) {
	s := newStack(t)
	if resp, out := s.do(t, "POST", "/api/secrets", secretBody()); resp.StatusCode != http.StatusCreated {
		t.Fatalf("anonymous create = %d %v", resp.StatusCode, out)
	}
	if resp, out := s.do(t, "POST", "/api/requests", requestBody()); resp.StatusCode != http.StatusCreated {
		t.Fatalf("anonymous request = %d %v", resp.StatusCode, out)
	}
}

// R11.2
func TestRequireAuthGatesCreateOnly(t *testing.T) {
	s := newStack(t, "--require-auth")
	for _, path := range []string{"/api/secrets", "/api/requests"} {
		body := secretBody()
		if path == "/api/requests" {
			body = requestBody()
		}
		if resp, out := s.do(t, "POST", path, body); resp.StatusCode != http.StatusUnauthorized || out["error"] != "auth_required" {
			t.Fatalf("anonymous %s = %d %v", path, resp.StatusCode, out)
		}
		if resp, out := s.do(t, "POST", path, body, "Authorization", "Bearer "+ciToken); resp.StatusCode != http.StatusCreated {
			t.Fatalf("token %s = %d %v", path, resp.StatusCode, out)
		}
		if resp, out := s.do(t, "POST", path, body, "Cookie", s.session(t)); resp.StatusCode != http.StatusCreated {
			t.Fatalf("session %s = %d %v", path, resp.StatusCode, out)
		}
	}

	// Opening a secret and answering a request need no auth.
	_, c := s.do(t, "POST", "/api/secrets", secretBody(), "Authorization", "Bearer "+ciToken)
	open := map[string]any{"verifier": bytesOf('v', 32), "key_verifier": bytesOf('k', 32)}
	if resp, out := s.do(t, "POST", "/api/secrets/"+c["id"].(string)+"/open", open); resp.StatusCode != http.StatusOK {
		t.Fatalf("anonymous open = %d %v", resp.StatusCode, out)
	}
	_, rq := s.do(t, "POST", "/api/requests", requestBody(), "Authorization", "Bearer "+ciToken)
	answer := secretBody()
	delete(answer, "expires_in")
	answer["respond_proof"], answer["eph_pub"] = bytesOf('p', 32), bytesOf('e', 32)
	if resp, out := s.do(t, "POST", "/api/requests/"+rq["id"].(string)+"/response", answer); resp.StatusCode != http.StatusCreated {
		t.Fatalf("anonymous response = %d %v", resp.StatusCode, out)
	}
}

// R11.5
func TestAPITokens(t *testing.T) {
	s := newStack(t)
	for tok, want := range map[string]any{ciToken: "ci", "deploy-secret-0123456789abcdefghijk": "deploy"} {
		if u := s.user(t, "Authorization", "Bearer "+tok); u != want {
			t.Fatalf("actor for %s = %v, want %v", tok, u, want)
		}
	}
	if u := s.user(t, "Authorization", "bearer "+ciToken); u != "ci" {
		t.Fatalf("lower-case scheme: actor = %v", u)
	}
	// A wrong token is refused, not treated as anonymous, so a CLI user notices.
	for _, tok := range []string{"nope", ciToken[:len(ciToken)-1], ciToken + "x", ""} {
		resp, out := s.do(t, "POST", "/api/secrets", secretBody(), "Authorization", "Bearer "+tok)
		if resp.StatusCode != http.StatusUnauthorized || out["error"] != "invalid_token" {
			t.Fatalf("token %q = %d %v", tok, resp.StatusCode, out)
		}
	}
}

func TestAPITokenFlag(t *testing.T) {
	long := strings.Repeat("s", 32)
	for _, bad := range []string{"ci", "ci:", ":" + long, "a:" + long + ",a:" + long + "x", "a:" + long + ",",
		"ci:" + long[1:],           // under 32 characters: guessable
		"a:" + long + ",b:" + long, // one secret for two names: the actor would be random
	} {
		if _, err := parseConfig([]string{"--api-token", bad}, env(nil)); err == nil {
			t.Errorf("--api-token %q: want error", bad)
		}
	}
	cfg, err := parseConfig(nil, env(map[string]string{"REPASS_API_TOKEN": "ci:a:" + long + ", deploy:" + long}))
	if err != nil || len(cfg.auth.APITokens) != 2 || cfg.auth.APITokens["ci"] != "a:"+long || cfg.auth.APITokens["deploy"] != long {
		t.Fatalf("tokens = %v, %v", cfg.auth.APITokens, err)
	}
	if _, err := parseConfig([]string{"--require-auth"}, env(nil)); err == nil {
		t.Fatal("--require-auth without a way to log in: want error")
	}
}

// R11.4. The public URL's trailing slash is allowed.
func TestCrossOriginStateChangesAre403(t *testing.T) {
	s := newStack(t, "--public-url", "https://secrets.example.com/")
	cases := []struct {
		name string
		hdr  []string
		want int
	}{
		{"no Origin (CLI)", nil, http.StatusCreated},
		{"public URL", []string{"Origin", "https://secrets.example.com"}, http.StatusCreated},
		{"same origin", []string{"Origin", s.url}, http.StatusCreated},
		{"other origin", []string{"Origin", "https://evil.example"}, http.StatusForbidden},
		{"other scheme", []string{"Origin", "http://secrets.example.com"}, http.StatusForbidden},
		{"null origin", []string{"Origin", "null"}, http.StatusForbidden},
		{"cross-site fetch", []string{"Sec-Fetch-Site", "cross-site"}, http.StatusForbidden},
	}
	for _, c := range cases {
		resp, out := s.do(t, "POST", "/api/secrets", secretBody(), c.hdr...)
		if resp.StatusCode != c.want {
			t.Errorf("%s: create = %d %v, want %d", c.name, resp.StatusCode, out, c.want)
		}
	}
	sess := s.session(t)
	if resp, _ := s.do(t, "POST", "/auth/logout", nil, "Cookie", sess, "Origin", "https://evil.example"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin logout = %d", resp.StatusCode)
	}
	if u := s.user(t, "Cookie", sess); u != "user@example.com" {
		t.Fatalf("session ended by cross-origin logout: user = %v", u)
	}
	if resp, _ := s.do(t, "GET", "/api/config", nil, "Origin", "https://evil.example"); resp.StatusCode != http.StatusOK {
		t.Fatalf("cross-origin GET = %d", resp.StatusCode)
	}
}

// --require-auth with an issuer but no allowed domains lets every account at
// that issuer in (with Google, anyone), so the server warns at startup.
func TestRequireAuthWithoutDomainsWarns(t *testing.T) {
	base := []string{"--require-auth", "--public-url", "https://s.example", "--oidc-issuer", "https://idp.example", "--oidc-client-id", "repass"}
	for _, c := range []struct {
		flags []string
		warn  bool
	}{
		{base, true},
		{append(base, "--oidc-allowed-domains", "example.com"), false},
		{[]string{"--public-url", "https://s.example", "--oidc-issuer", "https://idp.example", "--oidc-client-id", "repass"}, false},
		{[]string{"--require-auth", "--api-token", "ci:" + ciToken}, false},
	} {
		cfg, err := parseConfig(c.flags, env(nil))
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(strings.Join(warnings(cfg), "\n"), "lets every account"); got != c.warn {
			t.Errorf("%v: warning %v, want %v", c.flags, warnings(cfg), c.warn)
		}
	}
}
