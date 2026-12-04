package notify

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"repass/internal/events"
	"repass/internal/notify/smtptest"
)

func testMailer(t *testing.T, srv *smtptest.Server) *Mailer {
	t.Helper()
	port, _ := strconv.Atoi(srv.Port())
	m := NewMailer(MailConfig{Host: srv.Host(), Port: port, Username: "relay", Password: "pw", From: "repass <repass@example.com>"})
	m.backoff = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go m.Run(ctx)
	return m
}

var opened = events.Event{TS: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC), Event: events.SecretOpened, IDHash: "0123456789abcdef"}

func TestMailerSendsIDHashAndTimeOnly(t *testing.T) {
	srv := smtptest.New(t)
	m := testMailer(t, srv)
	m.Notify("alice@example.com", opened)
	answered := opened
	answered.Event = events.RequestAnswered
	m.Notify("bob@example.com", answered)

	got := srv.Wait(2, 5*time.Second)
	if len(got) != 2 {
		t.Fatalf("got %d mails, want 2", len(got))
	}
	for i, want := range []struct{ to, subject string }{
		{"alice@example.com", "Subject: repass: Your secret was opened"},
		{"bob@example.com", "Subject: repass: Your secret request was answered"},
	} {
		msg := got[i]
		if msg.From != "repass@example.com" || len(msg.To) != 1 || msg.To[0] != want.to || msg.Auth != "relay:pw" {
			t.Errorf("mail %d envelope = %+v", i, msg)
		}
		for _, s := range []string{want.subject, "To: <" + want.to + ">", "0123456789abcdef", "2026-12-04T10:00:00Z"} {
			if !strings.Contains(msg.Data, s) {
				t.Errorf("mail %d lacks %q:\n%s", i, s, msg.Data)
			}
		}
	}
}

func TestMailerRejectsHeaderInjection(t *testing.T) {
	srv := smtptest.New(t)
	m := testMailer(t, srv)
	m.Notify("a@example.com\r\nBcc: evil@example.com", opened)
	m.Notify("ok@example.com", opened)
	got := srv.Wait(2, time.Second)
	if len(got) != 1 || got[0].To[0] != "ok@example.com" || strings.Contains(got[0].Data, "evil") {
		t.Fatalf("mails = %+v", got)
	}
}

func TestMailerGivesUpAfterThreeRetries(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().(*net.TCPAddr)
	ln.Close() // nothing listens: every attempt fails
	m := NewMailer(MailConfig{Host: "127.0.0.1", Port: addr.Port, From: "repass@example.com"})
	var waits []time.Duration
	m.sleep = func(_ context.Context, d time.Duration) bool { waits = append(waits, d); return true }
	m.deliver(context.Background(), mailItem{"a@example.com", opened})
	if len(waits) != 3 || !(waits[0] < waits[1] && waits[1] < waits[2]) {
		t.Fatalf("waits %v, want 3 growing backoffs", waits)
	}
}
