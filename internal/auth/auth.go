// Package auth identifies callers (OIDC login sessions and API tokens),
// serves the /auth/ login flow, and rejects cross-origin state changes.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"repass/internal/events"
)

const (
	SessionTTL = 12 * time.Hour
	loginTTL   = 10 * time.Minute // time allowed at the identity provider

	sessionCookie = "repass_session"
	loginCookie   = "repass_login" // state.nonce.pkce_verifier for one login attempt
)

// Sessions is the session part of the store.
type Sessions interface {
	CreateSession(ctx context.Context, email string, expiresAt, now time.Time) (string, error)
	Session(ctx context.Context, token string, now time.Time) (string, error)
	DeleteSession(ctx context.Context, token string) error
}

type Config struct {
	PublicURL      string // site origin, e.g. https://secrets.example.com
	Issuer         string // OIDC issuer URL; empty disables login
	ClientID       string
	ClientSecret   string
	AllowedDomains []string           // email domains allowed to log in; empty allows any
	EmailClaim     string             // ID token claim holding the email; "email" when empty
	APITokens      map[string]string  // name → secret
	Emit           func(events.Event) // receives audit events; nil drops them
}

type apiToken struct {
	name string
	hash [32]byte
}

type Auth struct {
	sessions Sessions
	now      func() time.Time
	client   *http.Client // for the identity provider
	oauth    *oauth2.Config
	verifier *oidc.IDTokenVerifier
	claim    string
	domains  []string
	secure   bool // Secure cookies; off only for an http:// public URL
	tokens   []apiToken
	origin   *http.CrossOriginProtection
	emitFn   func(events.Event)
}

// New validates cfg and, when an issuer is set, runs OIDC discovery.
func New(cfg Config, sessions Sessions, now func() time.Time) (*Auth, error) {
	cfg.PublicURL = strings.TrimSuffix(cfg.PublicURL, "/")
	a := &Auth{
		sessions: sessions,
		now:      now,
		client:   &http.Client{Timeout: 10 * time.Second},
		claim:    cfg.EmailClaim,
		secure:   !strings.HasPrefix(cfg.PublicURL, "http://"),
		origin:   http.NewCrossOriginProtection(),
		emitFn:   cfg.Emit,
	}
	if a.claim == "" {
		a.claim = "email"
	}
	for _, d := range cfg.AllowedDomains {
		a.domains = append(a.domains, asciiLower(d))
	}
	for name, secret := range cfg.APITokens {
		a.tokens = append(a.tokens, apiToken{name, sha256.Sum256([]byte(secret))})
	}
	if cfg.PublicURL != "" {
		if err := a.origin.AddTrustedOrigin(cfg.PublicURL); err != nil {
			return nil, fmt.Errorf("public URL: %w", err)
		}
	}
	a.origin.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.emit(r, events.AuthDenied, "", "cross_origin")
		writeError(w, http.StatusForbidden, "cross_origin")
	}))
	if cfg.Issuer == "" {
		return a, nil
	}
	if cfg.PublicURL == "" || cfg.ClientID == "" {
		return nil, errors.New("OIDC login needs a public URL and a client ID")
	}
	ctx := oidc.ClientContext(context.Background(), a.client) // also used for later JWKS fetches
	p, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery: %w", err)
	}
	a.verifier = p.Verifier(&oidc.Config{ClientID: cfg.ClientID})
	a.oauth = &oauth2.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		Endpoint:     p.Endpoint(),
		RedirectURL:  cfg.PublicURL + "/auth/callback",
		Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
	}
	return a, nil
}

// emit sends an auth event for the request r.
func (a *Auth) emit(r *http.Request, name, actor, reason string) {
	if a.emitFn != nil {
		a.emitFn(events.Event{TS: a.now(), Event: name, Actor: actor, IP: events.ClientIP(r), Reason: reason})
	}
}

// LoginEnabled reports whether OIDC login is configured.
func (a *Auth) LoginEnabled() bool { return a.oauth != nil }

type actorKey struct{}

type caller struct {
	actor   string
	session bool // identified by a login session, so actor is an email
}

// Actor returns the caller identified by API: a login email, an API token's
// name, or "" for an anonymous caller.
func Actor(ctx context.Context) string {
	c, _ := ctx.Value(actorKey{}).(caller)
	return c.actor
}

// LoginEmail returns the email of a caller identified by a login session,
// or "" for an API token or an anonymous caller.
func LoginEmail(ctx context.Context) string {
	if c, _ := ctx.Value(actorKey{}).(caller); c.session {
		return c.actor
	}
	return ""
}

func writeError(w http.ResponseWriter, code int, errCode string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	fmt.Fprintf(w, "{\"error\":%q}\n", errCode)
}

// API wraps the API handler: it rejects cross-origin state changes and puts
// the caller's identity in the request context (see Actor). A wrong API
// token is rejected with 401 rather than treated as anonymous.
func (a *Auth) API(next http.Handler) http.Handler {
	return a.origin.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, ok := a.identify(r)
		if !ok {
			a.emit(r, events.AuthDenied, "", "invalid_token")
			writeError(w, http.StatusUnauthorized, "invalid_token")
			return
		}
		if c.actor != "" {
			r = r.WithContext(context.WithValue(r.Context(), actorKey{}, c))
		}
		next.ServeHTTP(w, r)
	}))
}

func (a *Auth) identify(r *http.Request) (caller, bool) {
	if scheme, tok, _ := strings.Cut(r.Header.Get("Authorization"), " "); strings.EqualFold(scheme, "Bearer") {
		name := a.tokenName(tok)
		return caller{actor: name}, name != ""
	}
	c, err := r.Cookie(a.cookieName(sessionCookie))
	if err != nil {
		return caller{}, true
	}
	email, err := a.sessions.Session(r.Context(), c.Value, a.now())
	if err != nil {
		return caller{}, true // expired or unknown: anonymous
	}
	return caller{actor: email, session: true}, true
}

// tokenName compares tok with every configured token in constant time.
func (a *Auth) tokenName(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	name := ""
	for _, t := range a.tokens {
		if subtle.ConstantTimeCompare(sum[:], t.hash[:]) == 1 {
			name = t.name
		}
	}
	return name
}

// Routes serves /auth/login, /auth/callback, and /auth/logout.
func (a *Auth) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/login", a.login)
	mux.HandleFunc("GET /auth/callback", a.callback)
	mux.HandleFunc("POST /auth/logout", a.logout)
	return a.origin.Handler(mux)
}

// cookieName adds the __Host- prefix to Secure cookies: browsers then refuse
// the cookie from a sibling subdomain, which could otherwise plant its own
// session or login attempt.
func (a *Auth) cookieName(name string) string {
	if a.secure {
		return "__Host-" + name
	}
	return name
}

// setCookie sets a cookie for maxAge, or deletes it when maxAge is 0.
func (a *Auth) setCookie(w http.ResponseWriter, name, value string, maxAge time.Duration) {
	age := int(maxAge / time.Second)
	if age == 0 {
		age = -1 // Max-Age=0
	}
	http.SetCookie(w, &http.Cookie{
		Name: a.cookieName(name), Value: value, Path: "/", MaxAge: age,
		HttpOnly: true, Secure: a.secure, SameSite: http.SameSiteLaxMode,
	})
}

func (a *Auth) login(w http.ResponseWriter, r *http.Request) {
	if a.oauth == nil {
		http.NotFound(w, r)
		return
	}
	state, nonce, verifier := rand.Text(), rand.Text(), oauth2.GenerateVerifier()
	a.setCookie(w, loginCookie, state+"."+nonce+"."+verifier, loginTTL)
	http.Redirect(w, r, a.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusFound)
}

// loginFailed answers a failed callback; all but an internal error are audited as denials.
func (a *Auth) loginFailed(w http.ResponseWriter, r *http.Request, code int, msg string) {
	if code != http.StatusInternalServerError {
		a.emit(r, events.AuthDenied, "", "login_rejected")
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "Login failed: "+msg, code)
}

func (a *Auth) callback(w http.ResponseWriter, r *http.Request) {
	if a.oauth == nil {
		http.NotFound(w, r)
		return
	}
	c, err := r.Cookie(a.cookieName(loginCookie))
	a.setCookie(w, loginCookie, "", 0)
	var parts []string
	if err == nil {
		parts = strings.Split(c.Value, ".")
	}
	q := r.URL.Query()
	if len(parts) != 3 || subtle.ConstantTimeCompare([]byte(parts[0]), []byte(q.Get("state"))) != 1 {
		a.loginFailed(w, r, http.StatusBadRequest, "the login attempt expired or came from another browser. Try again.")
		return
	}
	if q.Get("error") != "" {
		a.loginFailed(w, r, http.StatusForbidden, "the identity provider refused the login.")
		return
	}
	ctx := context.WithValue(r.Context(), oauth2.HTTPClient, a.client)
	tok, err := a.oauth.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(parts[2]))
	if err != nil {
		log.Printf("auth: code exchange: %v", err)
		a.loginFailed(w, r, http.StatusBadGateway, "the identity provider did not confirm the login.")
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	idt, err := a.verifier.Verify(ctx, raw)
	if err != nil || subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(parts[1])) != 1 {
		log.Printf("auth: ID token: %v", err)
		a.loginFailed(w, r, http.StatusBadGateway, "the identity provider did not confirm the login.")
		return
	}
	email, err := a.email(idt)
	if err != nil {
		a.loginFailed(w, r, http.StatusForbidden, err.Error()+".")
		return
	}
	now := a.now()
	sess, err := a.sessions.CreateSession(r.Context(), email, now.Add(SessionTTL), now)
	if err != nil {
		log.Printf("auth: create session: %v", err)
		a.loginFailed(w, r, http.StatusInternalServerError, "try again later.")
		return
	}
	a.setCookie(w, sessionCookie, sess, SessionTTL)
	a.emit(r, events.Login, email, "")
	http.Redirect(w, r, "/", http.StatusFound)
}

// email returns the login email from the configured claim. With the default
// "email" claim it must be marked verified; another claim (e.g. Entra ID's
// preferred_username) is trusted as the provider gives it.
func (a *Auth) email(idt *oidc.IDToken) (string, error) {
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		return "", errors.New("unreadable ID token")
	}
	email, _ := claims[a.claim].(string)
	at := strings.LastIndexByte(email, '@')
	if at < 1 || at == len(email)-1 {
		return "", errors.New("your account has no email address")
	}
	if v := claims["email_verified"]; a.claim == "email" && v != true && v != "true" {
		return "", errors.New("your email address is not verified")
	}
	if len(a.domains) > 0 && !slices.Contains(a.domains, asciiLower(email[at+1:])) {
		return "", errors.New("your email domain is not allowed here")
	}
	return email, nil
}

// asciiLower lower-cases A-Z only. strings.ToLower would also map look-alikes
// such as the Kelvin sign U+212A to "k", letting "\u212Aaist.example" pass
// as kaist.example.
func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

func (a *Auth) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(a.cookieName(sessionCookie)); err == nil {
		email, _ := a.sessions.Session(r.Context(), c.Value, a.now())
		if err := a.sessions.DeleteSession(r.Context(), c.Value); err != nil {
			log.Printf("auth: delete session: %v", err)
			writeError(w, http.StatusInternalServerError, "internal")
			return
		}
		if email != "" {
			a.emit(r, events.Logout, email, "")
		}
	}
	a.setCookie(w, sessionCookie, "", 0)
	w.WriteHeader(http.StatusNoContent)
}
