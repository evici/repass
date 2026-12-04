package events

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"
)

func TestIDHashIsFirst16HexOfSHA256(t *testing.T) {
	// SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
	if got := IDHash("abc"); got != "ba7816bf8f01cfea" {
		t.Fatalf("IDHash = %q", got)
	}
	if IDHash("") != "" {
		t.Fatal("no id must give no id_hash")
	}
}

func TestAuditWritesOneJSONLinePerEvent(t *testing.T) {
	var buf bytes.Buffer
	emit := Audit(&buf)
	ts := time.Date(2026, 12, 4, 10, 0, 0, 0, time.FixedZone("x", 3600))
	exp := ts.Add(time.Hour)
	emit(Event{TS: ts, Event: SecretCreated, IDHash: IDHash("abc"), Actor: "a@example.com", IP: "192.0.2.1",
		OneTime: new(true), HasFile: new(false), ExpiresAt: &exp})
	emit(Event{TS: ts, Event: Login, Actor: "a@example.com", IP: "192.0.2.1"})

	lines := bytes.Split(bytes.TrimSuffix(buf.Bytes(), []byte("\n")), []byte("\n"))
	if len(lines) != 2 {
		t.Fatalf("want 2 lines, got %q", buf.String())
	}
	var got map[string]any
	if err := json.Unmarshal(lines[0], &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"ts": "2026-12-04T09:00:00Z", "event": "secret.created", "id_hash": "ba7816bf8f01cfea",
		"actor": "a@example.com", "ip": "192.0.2.1", "one_time": true, "has_file": false,
		"expires_at": "2026-12-04T10:00:00Z",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, want %v", k, got[k], v)
		}
	}
	if err := json.Unmarshal(lines[1], &got); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"id_hash", "one_time", "has_file", "expires_at"} {
		if v, ok := got[k]; !ok || v != nil && v != "" {
			t.Errorf("login line: %s = %v (present %v), want empty", k, v, ok)
		}
	}
}

func TestFanoutCallsEverySink(t *testing.T) {
	var a, b int
	Fanout(func(Event) { a++ }, nil, func(Event) { b++ })(Event{})
	if a != 1 || b != 1 {
		t.Fatalf("a=%d b=%d", a, b)
	}
}

func TestClientIPIsPeerHost(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "[2001:db8::1]:4567"
	if got := ClientIP(r); got != "2001:db8::1" {
		t.Fatalf("ClientIP = %q", got)
	}
}
