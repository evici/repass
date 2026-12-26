package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"repass/internal/events"
)

// syncBuffer is an audit log destination safe for concurrent writes and reads.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type wantLine struct{ event, actor, reason, id string }

// R13: every create, open, burn, expire, request event, login, logout, and
// auth denial emits exactly one JSON line, and no raw id, token, or
// ciphertext appears in the log.
func TestAuditLogHasOneLinePerEventAndNoRawValues(t *testing.T) {
	s := newStack(t, "--require-auth")
	ci := []string{"Authorization", "Bearer " + ciToken}
	str := func(m map[string]any, k string) string { v, _ := m[k].(string); return v }
	post := func(path string, body any, hdr ...string) map[string]any {
		t.Helper()
		resp, out := s.do(t, "POST", path, body, hdr...)
		if resp.StatusCode/100 != 2 {
			t.Fatalf("POST %s = %d %v", path, resp.StatusCode, out)
		}
		return out
	}
	del := func(path, header, token string) {
		t.Helper()
		if resp, _ := s.do(t, "DELETE", path, nil, header, token); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("DELETE %s = %d", path, resp.StatusCode)
		}
	}
	open := map[string]any{"verifier": bytesOf('v', 32), "key_verifier": bytesOf('k', 32)}
	wrong := map[string]any{"verifier": bytesOf('w', 32), "key_verifier": bytesOf('k', 32)}
	answer := secretBody()
	delete(answer, "expires_in")
	answer["respond_proof"], answer["eph_pub"] = bytesOf('p', 32), bytesOf('e', 32)

	sess := s.session(t)
	a := post("/api/secrets", secretBody(), "Cookie", sess)
	post("/api/secrets/"+str(a, "id")+"/open", open)

	keep := secretBody()
	keep["one_time"] = false
	b := post("/api/secrets", keep, ci...)
	del("/api/secrets/"+str(b, "id"), "X-Status-Token", str(b, "status_token"))
	del("/api/secrets/"+str(b, "id"), "X-Status-Token", str(b, "status_token")) // already burned: no event

	pw := secretBody() // password-protected (meta flags 1), so wrong verifiers count
	pw["meta"] = b64.EncodeToString(append([]byte{1, 1}, make([]byte, 300)...))
	c := post("/api/secrets", pw, ci...)
	for range 10 {
		s.do(t, "POST", "/api/secrets/"+str(c, "id")+"/open", wrong)
	}

	r := post("/api/requests", requestBody(), ci...)
	post("/api/requests/"+str(r, "id")+"/response", answer)
	post("/api/requests/"+str(r, "id")+"/open", open, "X-Manage-Token", str(r, "manage_token"))

	r2 := post("/api/requests", requestBody(), ci...)
	del("/api/requests/"+str(r2, "id"), "X-Manage-Token", str(r2, "manage_token"))

	d := post("/api/secrets", secretBody(), ci...)
	r3 := post("/api/requests", requestBody(), ci...)
	s.advance(time.Hour)
	sweep(t.Context(), s.st, s.clock(), s.emit)

	if resp, _ := s.do(t, "POST", "/auth/logout", nil, "Cookie", sess); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("logout = %d", resp.StatusCode)
	}
	s.do(t, "POST", "/api/secrets", secretBody(), "Authorization", "Bearer wrong-token-0123456789")
	s.do(t, "POST", "/api/secrets", secretBody(), append(ci, "Origin", "https://evil.example")...)
	s.do(t, "POST", "/api/requests", requestBody())
	s.idp.SetClaims(map[string]any{"email_verified": false})
	s.login(t, nil)
	// The identity provider refuses the login.
	start, _ := s.do(t, "GET", "/auth/login", nil)
	authz, _ := url.Parse(start.Header.Get("Location"))
	lc := cookie(start, "repass_login")
	if resp, _ := s.do(t, "GET", "/auth/callback?error=access_denied&state="+authz.Query().Get("state"), nil,
		"Cookie", lc.Name+"="+lc.Value); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("refused callback = %d", resp.StatusCode)
	}

	user := "user@example.com"
	want := []wantLine{
		{events.Login, user, "", ""},
		{events.SecretCreated, user, "", str(a, "id")},
		{events.SecretOpened, "", "", str(a, "id")},
		{events.SecretCreated, "ci", "", str(b, "id")},
		{events.SecretBurned, "", "creator", str(b, "id")},
		{events.SecretCreated, "ci", "", str(c, "id")},
		{events.SecretBurned, "", "attempts", str(c, "id")},
		{events.RequestCreated, "ci", "", str(r, "id")},
		{events.RequestAnswered, "", "", str(r, "id")},
		{events.RequestOpened, "", "", str(r, "id")},
		{events.RequestCreated, "ci", "", str(r2, "id")},
		{events.RequestBurned, "", "creator", str(r2, "id")},
		{events.SecretCreated, "ci", "", str(d, "id")},
		{events.RequestCreated, "ci", "", str(r3, "id")},
		{events.SecretExpired, "", "", str(d, "id")},
		{events.RequestExpired, "", "", str(r3, "id")},
		{events.Logout, user, "", ""},
		{events.AuthDenied, "", "invalid_token", ""},
		{events.AuthDenied, "", "cross_origin", ""},
		{events.AuthDenied, "", "auth_required", ""},
		{events.AuthDenied, "", "login_rejected", ""},
		{events.AuthDenied, "", "login_rejected", ""},
	}
	log := s.audit.String()
	lines := strings.Split(strings.TrimSuffix(log, "\n"), "\n")
	if len(lines) != len(want) {
		t.Errorf("%d lines, want %d:\n%s", len(lines), len(want), log)
	}
	for i, line := range lines {
		var got map[string]any
		if err := json.Unmarshal([]byte(line), &got); err != nil {
			t.Fatalf("line %d is not JSON: %s", i, line)
		}
		for _, k := range []string{"ts", "event", "id_hash", "actor", "ip", "one_time", "has_file", "expires_at"} {
			if _, ok := got[k]; !ok {
				t.Errorf("line %d has no %s: %s", i, k, line)
			}
		}
		if i >= len(want) {
			continue
		}
		w := want[i]
		ip := "127.0.0.1"
		if strings.HasSuffix(w.event, ".expired") {
			ip = "" // the sweeper, not a client
		}
		if got["event"] != w.event || got["actor"] != w.actor || str(got, "reason") != w.reason ||
			got["id_hash"] != events.IDHash(w.id) || got["ip"] != ip {
			t.Errorf("line %d = %s\nwant %+v", i, line, w)
		}
	}

	// The created line carries the secret's properties.
	var created map[string]any
	json.Unmarshal([]byte(lines[3]), &created)
	exp, _ := time.Parse(time.RFC3339, str(created, "expires_at"))
	if created["one_time"] != false || created["has_file"] != false || exp.Unix() != s.clock().Unix() {
		t.Errorf("secret.created line %v: want one_time false, has_file false, expires_at %v", created, s.clock())
	}

	raw := []string{ciToken, "wrong-token-0123456789", strings.TrimPrefix(sess, "repass_session="),
		str(secretBody(), "meta"), bytesOf('v', 32), bytesOf('k', 32), bytesOf('w', 32), bytesOf('p', 32), bytesOf('e', 32)}
	for _, m := range []map[string]any{a, b, c, d, r, r2, r3} {
		for _, k := range []string{"id", "status_token", "manage_token", "upload_token"} {
			if v := str(m, k); v != "" {
				raw = append(raw, v)
			}
		}
	}
	for _, v := range raw {
		if strings.Contains(log, v) {
			t.Errorf("audit log contains raw value %q", v)
		}
	}
}

// A client can't flood the audit log with denials: past a burst of 10 they
// are still refused but no longer logged.
func TestAuthDeniedLinesAreCappedPerClient(t *testing.T) {
	s := newStack(t)
	denials := func() int { return strings.Count(s.audit.String(), `"event":"auth.denied"`) }
	for range 15 {
		if resp, _ := s.do(t, "GET", "/api/config", nil, "Authorization", "Bearer wrong"); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("wrong token = %d", resp.StatusCode)
		}
	}
	if n := denials(); n != 10 {
		t.Fatalf("auth.denied lines = %d, want 10", n)
	}
	s.advance(time.Minute)
	s.do(t, "GET", "/api/config", nil, "Authorization", "Bearer wrong")
	if n := denials(); n != 11 {
		t.Fatalf("auth.denied lines a minute later = %d, want 11", n)
	}
}

// The cap applies to the audit log and webhook only: metrics still count
// every denial, so an attack's volume shows.
func TestEmitterCapsLogNotMetrics(t *testing.T) {
	var logged, counted int
	now := time.Unix(1_800_000_000, 0)
	emit := newEmitter(func() time.Time { return now }, func(events.Event) { logged++ }, func(events.Event) { counted++ })
	for range 15 {
		emit(events.Event{Event: events.AuthDenied, IP: "198.51.100.1"})
	}
	if logged != 10 || counted != 15 {
		t.Fatalf("logged %d, counted %d; want 10, 15", logged, counted)
	}
}

// request.ready reaches the audit log only with --request-ready-events, and
// request.answered is logged either way.
func TestRequestReadyEventsFlag(t *testing.T) {
	cfg, err := parseConfig(nil, env(map[string]string{"REPASS_REQUEST_READY_EVENTS": "true"}))
	if err != nil || !cfg.api.ReadyEvents {
		t.Fatalf("from the environment: %v, %v", cfg.api.ReadyEvents, err)
	}
	for want, flags := range map[int][]string{0: nil, 1: {"--request-ready-events"}} {
		s := newStack(t, flags...)
		_, r := s.do(t, "POST", "/api/requests", requestBody())
		answer := secretBody()
		delete(answer, "expires_in")
		answer["respond_proof"], answer["eph_pub"] = bytesOf('p', 32), bytesOf('e', 32)
		if resp, out := s.do(t, "POST", "/api/requests/"+r["id"].(string)+"/response", answer); resp.StatusCode != http.StatusCreated {
			t.Fatalf("respond = %d %v", resp.StatusCode, out)
		}
		log := s.audit.String()
		if n := strings.Count(log, `"event":"request.ready"`); n != want || strings.Count(log, `"event":"request.answered"`) != 1 {
			t.Errorf("flags %v: %d ready lines, want %d:\n%s", flags, n, want, log)
		}
	}
}
