package notify

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"

	"repass/internal/events"
)

// MailConfig is the SMTP relay that sends notifications.
type MailConfig struct {
	Host     string
	Port     int
	Username string // with Password: AUTH PLAIN, which net/smtp sends only over TLS or to localhost
	Password string
	From     string
}

type mailItem struct {
	to string
	e  events.Event
}

// Mailer emails creators who asked to be told when their secret is opened or
// their request is answered. Mails wait in an in-memory queue (lost on
// restart, dropped when full); a failed send is retried 3 times with backoff.
type Mailer struct {
	cfg     MailConfig
	queue   *queue[mailItem]
	backoff []time.Duration
	sleep   func(ctx context.Context, d time.Duration) bool
	timeout time.Duration // for one whole SMTP conversation
}

func NewMailer(cfg MailConfig) *Mailer {
	return &Mailer{
		cfg:     cfg,
		queue:   newQueue[mailItem](),
		backoff: []time.Duration{time.Second, 10 * time.Second, time.Minute},
		sleep:   sleep,
		timeout: 30 * time.Second,
	}
}

// Stats returns the delivery counts and the age of the oldest pending mail.
func (m *Mailer) Stats() Stats { return m.queue.snapshot() }

// Notify queues a notification about e for to without blocking.
func (m *Mailer) Notify(to string, e events.Event) {
	if !m.queue.add(mailItem{to, e}) {
		log.Printf("email: queue full, dropped a %s notification", e.Event)
	}
}

// Run sends queued mails one at a time until ctx is done.
func (m *Mailer) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case it := <-m.queue.items:
			m.deliver(ctx, it)
		}
	}
}

func (m *Mailer) deliver(ctx context.Context, it mailItem) {
	to, err := mail.ParseAddress(it.to)
	if err != nil {
		m.queue.failed()
		log.Printf("email: dropped a %s notification: bad recipient address", it.e.Event)
		return
	}
	msg, err := m.message(to, it.e)
	if err != nil {
		m.queue.failed()
		log.Printf("email: could not write a %s notification", it.e.Event)
		return
	}
	for i := 0; ; i++ {
		err := m.send(to.Address, msg)
		if err == nil {
			m.queue.sent()
			return
		}
		if i == len(m.backoff) {
			m.queue.failed()
			log.Printf("email: giving up on a %s notification after %d attempts: %s", it.e.Event, i+1, reason(err))
			return
		}
		if !m.sleep(ctx, m.backoff[i]) {
			m.queue.abandoned()
			return
		}
		m.queue.retried()
	}
}

var subjects = map[string]string{
	events.SecretOpened:    "Your secret was opened",
	events.RequestAnswered: "Your secret request was answered",
}

// message builds the mail. It holds only the id_hash and the time.
func (m *Mailer) message(to *mail.Address, e events.Event) ([]byte, error) {
	subject, ok := subjects[e.Event]
	if !ok {
		return nil, fmt.Errorf("no mail for event %q", e.Event)
	}
	from, err := mail.ParseAddress(m.cfg.From)
	if err != nil {
		return nil, fmt.Errorf("from address: %w", err)
	}
	what := "Secret"
	if e.Event == events.RequestAnswered {
		what = "Request"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", from)
	fmt.Fprintf(&b, "To: %s\r\n", to)
	fmt.Fprintf(&b, "Subject: repass: %s\r\n", subject)
	fmt.Fprintf(&b, "Date: %s\r\n", e.TS.UTC().Format(time.RFC1123Z))
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n")
	fmt.Fprintf(&b, "%s.\r\n\r\n", subject)
	fmt.Fprintf(&b, "%s: %s\r\n", what, e.IDHash)
	fmt.Fprintf(&b, "Time: %s\r\n", e.TS.UTC().Format(time.RFC3339))
	return []byte(b.String()), nil
}

// errAuth marks an attempt that ended at SMTP authentication, e.g. because
// the relay offers none or the connection has no TLS.
var errAuth = errors.New("SMTP authentication")

// send makes one SMTP attempt. It upgrades with STARTTLS when the server
// offers it and authenticates when a username is set.
func (m *Mailer) send(to string, msg []byte) error {
	addr := net.JoinHostPort(m.cfg.Host, fmt.Sprint(m.cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, m.timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(m.timeout))
	c, err := smtp.NewClient(conn, m.cfg.Host)
	if err != nil {
		return err
	}
	defer c.Close()
	if ok, _ := c.Extension("STARTTLS"); ok {
		if err := c.StartTLS(&tls.Config{ServerName: m.cfg.Host}); err != nil {
			return err
		}
	}
	if m.cfg.Username != "" {
		if ok, _ := c.Extension("AUTH"); !ok {
			return errAuth
		}
		if err := c.Auth(smtp.PlainAuth("", m.cfg.Username, m.cfg.Password, m.cfg.Host)); err != nil {
			return fmt.Errorf("%w: %w", errAuth, err)
		}
	}
	from, _ := mail.ParseAddress(m.cfg.From)
	if err := c.Mail(from.Address); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	// The relay has accepted the message. A failed goodbye doesn't change that,
	// and reporting it would send the mail again.
	_ = c.Quit()
	return nil
}
