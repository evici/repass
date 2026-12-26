package notify

import (
	"bytes"
	"context"
	"log"
	"net"
	"net/http/httptest"
	"net/textproto"
	"os"
	"strings"
	"testing"
	"time"

	"repass/internal/events"
)

// captureLog returns what f logs.
func captureLog(f func()) string {
	var b bytes.Buffer
	log.SetOutput(&b)
	defer log.SetOutput(os.Stderr)
	f()
	return b.String()
}

func noSleep(context.Context, time.Duration) bool { return true }

// closedPort returns a local address nothing listens on.
func closedPort(t *testing.T) *net.TCPAddr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	return ln.Addr().(*net.TCPAddr)
}

// rejectingSMTP refuses every recipient, repeating the address in its answer.
func rejectingSMTP(t *testing.T) *net.TCPAddr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			tp := textproto.NewConn(c)
			tp.PrintfLine("220 ready")
			for {
				line, err := tp.ReadLine()
				if err != nil {
					break
				}
				if strings.HasPrefix(line, "RCPT") {
					tp.PrintfLine("550 unknown user: %s", line)
				} else {
					tp.PrintfLine("250 ok")
				}
			}
			tp.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr)
}

// Logs say what went wrong, but not with whom: errors can repeat the webhook
// URL (often a credential itself), the relay's answer, or a user's address.
func TestLogsAreRedacted(t *testing.T) {
	webhook := func(url string) func() {
		w := NewWebhook(url, "whsec")
		w.sleep = noSleep
		return func() { w.deliver(context.Background(), []byte(`{}`)) }
	}
	mailer := func(addr *net.TCPAddr, to string) func() {
		m := NewMailer(MailConfig{Host: "127.0.0.1", Port: addr.Port, From: "relay@private.example"})
		m.sleep = noSleep
		return func() { m.deliver(context.Background(), mailItem{to, opened}) }
	}
	failing := httptest.NewServer(nil) // 404 for everything
	t.Cleanup(failing.Close)
	for name, c := range map[string]struct {
		act  func()
		want []string
	}{
		"webhook unreachable": {webhook("http://" + closedPort(t).String() + "/private-hook"), []string{"after 4 attempts", "connection refused"}},
		"webhook status":      {webhook(failing.URL + "/private-hook"), []string{"after 4 attempts", "status 404"}},
		"webhook bad URL":     {webhook("http://private.example:port/"), []string{"after 4 attempts"}},
		"email unreachable":   {mailer(closedPort(t), "private@example.com"), []string{events.SecretOpened, "after 4 attempts", "connection refused"}},
		"email rejected":      {mailer(rejectingSMTP(t), "private@example.com"), []string{events.SecretOpened, "after 4 attempts", "SMTP 550"}},
		"email bad address":   {mailer(closedPort(t), "private person@"), []string{events.SecretOpened, "recipient address"}},
	} {
		t.Run(name, func(t *testing.T) {
			got := captureLog(c.act)
			for _, w := range c.want {
				if !strings.Contains(got, w) {
					t.Errorf("log lacks %q", w)
				}
			}
			for _, bad := range []string{"private", "127.0.0.1", "example", "http:"} {
				if strings.Contains(got, bad) {
					t.Errorf("log shows %q", bad)
				}
			}
		})
	}
}
