// Package events defines the audit events repass emits and fans them out to
// the audit log, the webhook, and metrics.
package events

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"
)

// Event names.
const (
	SecretCreated   = "secret.created"
	SecretOpened    = "secret.opened"
	SecretBurned    = "secret.burned" // Reason: creator or attempts
	SecretExpired   = "secret.expired"
	RequestCreated  = "request.created"
	RequestAnswered = "request.answered" // an answer was submitted; its file may still be uploading
	RequestReady    = "request.ready"    // the answer can be opened; opt-in (api.Config.ReadyEvents)
	RequestOpened   = "request.opened"
	RequestBurned   = "request.burned" // Reason: creator or attempts
	RequestExpired  = "request.expired"
	Login           = "login"
	Logout          = "logout"
	AuthDenied      = "auth.denied" // Reason: auth_required, invalid_token, cross_origin, or login_rejected
)

// Event is one audit record. It never holds a raw id, token, or ciphertext.
// Fields that don't apply to an event are empty ("" or null).
type Event struct {
	TS        time.Time  `json:"ts"`
	Event     string     `json:"event"`
	IDHash    string     `json:"id_hash"`
	Actor     string     `json:"actor"` // login email or API token name; "" when anonymous
	IP        string     `json:"ip"`
	OneTime   *bool      `json:"one_time"`
	HasFile   *bool      `json:"has_file"`
	ExpiresAt *time.Time `json:"expires_at"`
	Reason    string     `json:"reason,omitempty"`
}

// MarshalJSON writes times in UTC.
func (e Event) MarshalJSON() ([]byte, error) {
	type plain Event
	e.TS = e.TS.UTC()
	if e.ExpiresAt != nil {
		t := e.ExpiresAt.UTC()
		e.ExpiresAt = &t
	}
	return json.Marshal(plain(e))
}

// IDHash is the first 16 hex characters of SHA-256(id), or "" for no id.
func IDHash(id string) string {
	if id == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:8])
}

// ClientIP is the client address of r without the port: the peer, or the
// forwarded client when the peer is a trusted proxy (server.Wrap rewrites RemoteAddr).
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// Fanout returns an emit function that passes each event to every non-nil sink in turn.
func Fanout(sinks ...func(Event)) func(Event) {
	return func(e Event) {
		for _, s := range sinks {
			if s != nil {
				s(e)
			}
		}
	}
}

// Audit returns a sink that writes each event as one JSON line to w.
func Audit(w io.Writer) func(Event) {
	var mu sync.Mutex
	return func(e Event) {
		line, err := json.Marshal(e)
		if err != nil {
			log.Printf("audit: %v", err)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if _, err := w.Write(append(line, '\n')); err != nil {
			log.Printf("audit: %v", err)
		}
	}
}
