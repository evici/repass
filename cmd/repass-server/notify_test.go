package main

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"repass/internal/events"
	"repass/internal/notify/smtptest"
)

// R12.1: a logged-in creator who opted in gets one email when the secret is
// opened or the request answered (a file answer once its upload completes),
// holding only the id_hash and the time.
// R12.2: anonymous and API-token creators cannot opt in.
func TestNotifyEmails(t *testing.T) {
	smtp := smtptest.New(t)
	s := newStack(t, "--smtp-host", smtp.Host(), "--smtp-port", smtp.Port(), "--smtp-from", "repass@example.com")
	sess := s.session(t)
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
	notifyOf := func(hdr ...string) any {
		_, out := s.do(t, "GET", "/api/config", nil, hdr...)
		return out["auth"].(map[string]any)["notify"]
	}
	if notifyOf() != false || notifyOf(ci...) != false || notifyOf("Cookie", sess) != true {
		t.Fatalf("config notify: anonymous %v, token %v, session %v", notifyOf(), notifyOf(ci...), notifyOf("Cookie", sess))
	}
	open := map[string]any{"verifier": bytesOf('v', 32), "key_verifier": bytesOf('k', 32)}
	withNotify := func(body map[string]any) map[string]any { body["notify"] = true; return body }
	answer := func(fileSize int) map[string]any {
		a := secretBody()
		delete(a, "expires_in")
		a["respond_proof"], a["eph_pub"] = bytesOf('p', 32), bytesOf('e', 32)
		if fileSize > 0 {
			a["file_size"] = fileSize
		}
		return a
	}

	// R12.2: these ask for notify but must not get it.
	for _, hdr := range [][]string{nil, ci} {
		a := post("/api/secrets", withNotify(secretBody()), hdr...)
		post("/api/secrets/"+str(a, "id")+"/open", open)
		r := post("/api/requests", withNotify(requestBody()), hdr...)
		post("/api/requests/"+str(r, "id")+"/response", answer(0))
	}
	// A session that doesn't ask gets nothing either.
	a := post("/api/secrets", secretBody(), "Cookie", sess)
	post("/api/secrets/"+str(a, "id")+"/open", open)

	// R12.1. A reusable secret notifies on its first open only.
	keep := withNotify(secretBody())
	keep["one_time"] = false
	sec := post("/api/secrets", keep, "Cookie", sess)
	post("/api/secrets/"+str(sec, "id")+"/open", open)
	post("/api/secrets/"+str(sec, "id")+"/open", open)

	req := post("/api/requests", withNotify(requestBody()), "Cookie", sess)
	post("/api/requests/"+str(req, "id")+"/response", answer(0))

	freq := post("/api/requests", withNotify(requestBody()), "Cookie", sess)
	up := post("/api/requests/"+str(freq, "id")+"/response", answer(24))
	if got := smtp.Wait(2, 5*time.Second); len(got) != 2 {
		t.Fatalf("before the file answer upload: %d mails, want 2", len(got))
	}
	part, _ := http.NewRequest("PUT", s.url+"/api/secrets/"+str(freq, "id")+"/file/0", strings.NewReader(strings.Repeat("x", 24)))
	part.Header.Set("Authorization", "Upload "+str(up, "upload_token"))
	if resp, err := s.client.Do(part); err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("part = %v, %v", resp, err)
	}
	for range 2 { // complete is idempotent and must not notify twice
		if resp, _ := s.do(t, "POST", "/api/secrets/"+str(freq, "id")+"/file/complete", nil,
			"Authorization", "Upload "+str(up, "upload_token")); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("complete = %d", resp.StatusCode)
		}
	}

	smtp.Wait(3, 5*time.Second)
	time.Sleep(200 * time.Millisecond) // let any stray mail arrive
	got := smtp.Messages()
	want := []struct{ subject, id string }{
		{"Your secret was opened", str(sec, "id")},
		{"Your secret request was answered", str(req, "id")},
		{"Your secret request was answered", str(freq, "id")},
	}
	if len(got) != len(want) {
		t.Fatalf("%d mails, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		m := got[i]
		if len(m.To) != 1 || m.To[0] != "user@example.com" || !strings.Contains(m.Data, w.subject) ||
			!strings.Contains(m.Data, events.IDHash(w.id)) {
			t.Errorf("mail %d = %+v, want %q about %s", i, m, w.subject, events.IDHash(w.id))
		}
		if strings.Contains(m.Data, w.id) {
			t.Errorf("mail %d contains the raw id", i)
		}
	}
}

func TestSMTPHostNeedsFrom(t *testing.T) {
	if _, err := parseConfig([]string{"--smtp-host", "mail.example.com"}, env(nil)); err == nil {
		t.Fatal("smtp-host without smtp-from accepted")
	}
	if _, err := parseConfig([]string{"--smtp-host", "mail.example.com", "--smtp-from", "repass@example.com"}, env(nil)); err != nil {
		t.Fatal(err)
	}
}
