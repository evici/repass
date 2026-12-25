// Package api serves the repass JSON API under /api/.
package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"repass/internal/auth"
	env "repass/internal/envelope"
	"repass/internal/events"
	"repass/internal/store"
)

// Store is the part of the store the API uses.
type Store interface {
	CreateSecret(ctx context.Context, ns store.NewSecret, now time.Time) (store.Created, error)
	OpenSecret(ctx context.Context, id string, keyVerifier, verifier []byte, now time.Time) (store.Opened, error)
	Status(ctx context.Context, id, statusToken string, now time.Time) (store.Status, error)
	Burn(ctx context.Context, id, statusToken string, now time.Time) (store.Status, bool, error)
	AppendPart(ctx context.Context, id, token string, part int, r io.Reader, now time.Time) error
	CompleteUpload(ctx context.Context, id, token string, now func() time.Time) (store.Completed, error)
	ReadFile(ctx context.Context, id, token string, w io.Writer, now time.Time) error

	CreateRequest(ctx context.Context, nr store.NewRequest, now time.Time) (store.CreatedRequest, error)
	RequestInfo(ctx context.Context, id string, now time.Time) (store.Request, error)
	RequestStatus(ctx context.Context, id, manageToken string, now time.Time) (store.Request, error)
	Respond(ctx context.Context, id string, proof []byte, ns store.NewSecret, now func() time.Time) (store.Answered, error)
	OpenRequest(ctx context.Context, id, manageToken string, keyVerifier, verifier []byte, now time.Time) (store.Opened, error)
	BurnRequest(ctx context.Context, id, manageToken string, now time.Time) (store.Request, bool, error)
}

type Config struct {
	MaxTextBytes      int   // largest accepted padded meta plaintext (envelope minus metaOverhead)
	MaxFileBytes      int64 // largest accepted file plaintext
	AllowCustomExpiry bool
	MaxExpiry         time.Duration      // upper bound for custom expiry
	RequireAuth       bool               // creating needs a login session or an API token
	Login             bool               // OIDC login is configured
	Emit              func(events.Event) // receives audit events; nil drops them
	// Notify emails a creator who opted in: secret.opened, or request.answered
	// once the answer is ready (with or without ReadyEvents).
	// nil disables notifications, and then notify in a create is ignored.
	Notify func(to string, e events.Event)
	// ReadyEvents also emits request.ready, once a request's answer can be opened.
	ReadyEvents bool
}

const (
	minExpiry    = 60 // seconds; lower bound for custom expiry
	metaVersion  = 0x01
	metaOverhead = 2 + 12 + 16 // version, flags, nonce, GCM tag
	maxMetaFlags = 0x01        // password
	verifierSize = 32

	// maxPartBytes bounds one upload part: 64 sealed chunks plus the stream header.
	maxPartBytes = 64*(env.ChunkSize+16) + 8
	// partReadTimeout replaces the server's whole-request read timeout for a part body.
	partReadTimeout = 5 * time.Minute
)

var presets = []int64{3600, 86400, 604800}

var b64 = base64.RawURLEncoding

type api struct {
	st  Store
	cfg Config
	now func() time.Time
}

// New returns the /api/ handler. now is the clock used for expiry decisions.
func New(st Store, cfg Config, now func() time.Time) http.Handler {
	a := &api{st: st, cfg: cfg, now: now}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/config", a.config)
	mux.HandleFunc("POST /api/secrets", a.createSecret)
	mux.HandleFunc("POST /api/secrets/{id}/open", a.openSecret)
	mux.HandleFunc("GET /api/secrets/{id}/status", a.secretStatus)
	mux.HandleFunc("DELETE /api/secrets/{id}", a.burnSecret)
	mux.HandleFunc("PUT /api/secrets/{id}/file/{part}", a.uploadPart)
	mux.HandleFunc("POST /api/secrets/{id}/file/complete", a.completeUpload)
	mux.HandleFunc("GET /api/secrets/{id}/file", a.downloadFile)
	mux.HandleFunc("POST /api/requests", a.createRequest)
	mux.HandleFunc("GET /api/requests/{id}", a.requestInfo)
	mux.HandleFunc("POST /api/requests/{id}/response", a.respond)
	mux.HandleFunc("POST /api/requests/{id}/open", a.openRequest)
	mux.HandleFunc("GET /api/requests/{id}/status", a.requestStatus)
	mux.HandleFunc("DELETE /api/requests/{id}", a.burnRequest)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not_found")
	})
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, errCode string) {
	writeJSON(w, code, map[string]string{"error": errCode})
}

// writeStoreError maps store errors; anything unexpected is logged and hidden.
func writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found")
	case errors.Is(err, store.ErrWrongKey):
		writeError(w, http.StatusForbidden, "wrong_key")
	case errors.Is(err, store.ErrWrongPassword):
		if err != store.ErrWrongPassword && err != store.ErrBurnedAttempts {
			log.Printf("api: store: %v", err) // burned, but deleting its files failed
		}
		writeError(w, http.StatusForbidden, "wrong_password")
	case errors.Is(err, store.ErrOutOfOrder):
		writeError(w, http.StatusConflict, "out_of_order")
	case errors.Is(err, store.ErrTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, "too_large")
	case errors.Is(err, store.ErrSizeMismatch):
		writeError(w, http.StatusBadRequest, "size_mismatch")
	case errors.Is(err, store.ErrAnswered):
		writeError(w, http.StatusConflict, "already_answered")
	default:
		log.Printf("api: store: %v", err)
		writeError(w, http.StatusInternalServerError, "internal")
	}
}

// decode reads exactly one JSON value of at most limit bytes into v. On
// failure it writes the error response and returns false.
func decode(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	err := dec.Decode(v)
	if err == nil {
		if err = dec.Decode(&struct{}{}); err == io.EOF {
			err = nil
		} else if err == nil {
			err = errors.New("trailing data")
		}
	}
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		writeError(w, http.StatusRequestEntityTooLarge, "too_large")
	case err != nil:
		writeError(w, http.StatusBadRequest, "bad_request")
	}
	return err == nil
}

func (a *api) config(w http.ResponseWriter, r *http.Request) {
	var user *string
	if actor := auth.Actor(r.Context()); actor != "" {
		user = &actor
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"max_text_bytes":      a.cfg.MaxTextBytes,
		"max_file_bytes":      a.cfg.MaxFileBytes,
		"expiry_presets":      presets,
		"allow_custom_expiry": a.cfg.AllowCustomExpiry,
		"min_expiry":          minExpiry,
		"max_expiry":          int64(a.cfg.MaxExpiry / time.Second),
		"auth": map[string]any{"required": a.cfg.RequireAuth, "login": a.cfg.Login, "user": user,
			"notify": a.notifyEmail(r, true) != ""},
	})
}

// emit sends e for the request r, adding the time, actor, IP, and id_hash.
func (a *api) emit(r *http.Request, name, id string, e events.Event) {
	if a.cfg.Emit == nil {
		return
	}
	e.TS, e.Event, e.IDHash = a.now(), name, events.IDHash(id)
	e.Actor, e.IP = auth.Actor(r.Context()), events.ClientIP(r)
	a.cfg.Emit(e)
}

// notifyEmail is the address to notify for a create that asked for it: the
// caller's login email when notifications are enabled, else "". API tokens
// and anonymous callers cannot opt in.
func (a *api) notifyEmail(r *http.Request, want bool) string {
	if !want || a.cfg.Notify == nil {
		return ""
	}
	return auth.LoginEmail(r.Context())
}

// notify emails to (if set) that the event name happened to id now. An address
// stored before notifications were turned off is dropped.
func (a *api) notify(to, name, id string) {
	if to != "" && a.cfg.Notify != nil {
		a.cfg.Notify(to, events.Event{TS: a.now(), Event: name, IDHash: events.IDHash(id)})
	}
}

// answerReady reports that id's answer can now be opened, and emails the
// requester if they asked. The store reports this once per request.
func (a *api) answerReady(r *http.Request, id string, hasFile bool, expires time.Time, email string) {
	if a.cfg.ReadyEvents {
		a.emit(r, events.RequestReady, id, events.Event{HasFile: &hasFile, ExpiresAt: &expires})
	}
	a.notify(email, events.RequestAnswered, id)
}

// gate enforces the create-gate (RequireAuth). On refusal it writes 401 and returns false.
func (a *api) gate(w http.ResponseWriter, r *http.Request) bool {
	if a.cfg.RequireAuth && auth.Actor(r.Context()) == "" {
		a.emit(r, events.AuthDenied, "", events.Event{Reason: "auth_required"})
		writeError(w, http.StatusUnauthorized, "auth_required")
		return false
	}
	return true
}

func (a *api) validExpiry(secs int64) bool {
	if slices.Contains(presets, secs) {
		return true
	}
	return a.cfg.AllowCustomExpiry && secs >= minExpiry && secs <= int64(a.cfg.MaxExpiry/time.Second)
}

func decodeVerifier(s string) ([]byte, bool) {
	v, err := b64.DecodeString(s)
	return v, err == nil && len(v) == verifierSize
}

func (a *api) createSecret(w http.ResponseWriter, r *http.Request) {
	if !a.gate(w, r) {
		return
	}
	var req struct {
		ExpiresIn   *int64 `json:"expires_in"`
		OneTime     *bool  `json:"one_time"`
		Meta        string `json:"meta"`
		Verifier    string `json:"verifier"`
		KeyVerifier string `json:"key_verifier"`
		FileSize    *int64 `json:"file_size"` // ciphertext stream bytes; present for file secrets
		Notify      bool   `json:"notify"`
	}
	if !decode(w, r, a.metaBodyLimit(), &req) {
		return
	}
	ns, ok := a.newSecret(w, req.Meta, req.Verifier, req.KeyVerifier, req.FileSize)
	if !ok {
		return
	}
	if req.ExpiresIn == nil || !a.validExpiry(*req.ExpiresIn) {
		writeError(w, http.StatusBadRequest, "invalid_expiry")
		return
	}
	now := a.now()
	ns.OneTime = req.OneTime == nil || *req.OneTime
	ns.ExpiresAt = now.Add(time.Duration(*req.ExpiresIn) * time.Second)
	ns.NotifyEmail = a.notifyEmail(r, req.Notify)
	c, err := a.st.CreateSecret(r.Context(), ns, now)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	a.emit(r, events.SecretCreated, c.ID, events.Event{OneTime: new(ns.OneTime), HasFile: new(ns.HasFile), ExpiresAt: new(ns.ExpiresAt)})
	resp := map[string]string{"id": c.ID, "status_token": c.StatusToken, "expires_at": rfc3339(ns.ExpiresAt)}
	if c.UploadToken != "" {
		resp["upload_token"] = c.UploadToken
	}
	writeJSON(w, http.StatusCreated, resp)
}

// metaBodyLimit is the largest JSON body carrying a meta envelope: room for
// the base64 meta plus the other fields.
func (a *api) metaBodyLimit() int64 { return int64(a.cfg.MaxTextBytes+metaOverhead)*4/3 + 1024 }

// decodeMeta checks a base64 meta envelope (or label) against the format and
// size limit. On failure it writes the error response and returns false.
func (a *api) decodeMeta(w http.ResponseWriter, s string, maxFlags byte) ([]byte, bool) {
	meta, err := b64.DecodeString(s)
	switch {
	case err != nil:
		writeError(w, http.StatusBadRequest, "invalid_meta")
	case len(meta)-metaOverhead > a.cfg.MaxTextBytes:
		writeError(w, http.StatusRequestEntityTooLarge, "too_large")
	case len(meta) < metaOverhead || meta[0] != metaVersion || meta[1] > maxFlags:
		writeError(w, http.StatusBadRequest, "invalid_meta")
	default:
		return meta, true
	}
	return nil, false
}

// newSecret validates the parts of a secret or answer the client encrypted.
// On failure it writes the error response and returns false.
func (a *api) newSecret(w http.ResponseWriter, meta64, verifier64, keyVerifier64 string, fileSize *int64) (store.NewSecret, bool) {
	meta, ok := a.decodeMeta(w, meta64, maxMetaFlags)
	if !ok {
		return store.NewSecret{}, false
	}
	verifier, ok := decodeVerifier(verifier64)
	keyVerifier, kok := decodeVerifier(keyVerifier64)
	if !ok || !kok {
		writeError(w, http.StatusBadRequest, "invalid_verifier")
		return store.NewSecret{}, false
	}
	if fileSize != nil {
		switch {
		case *fileSize < env.StreamSize(0):
			writeError(w, http.StatusBadRequest, "bad_request")
			return store.NewSecret{}, false
		case *fileSize > env.StreamSize(a.cfg.MaxFileBytes):
			writeError(w, http.StatusRequestEntityTooLarge, "too_large")
			return store.NewSecret{}, false
		}
	}
	return store.NewSecret{
		Meta:        meta,
		Verifier:    verifier,
		KeyVerifier: keyVerifier,
		HasFile:     fileSize != nil,
		FileSize:    ptrValue(fileSize),
	}, true
}

// decodeOpen reads an open request's verifiers. On failure it writes the
// error response and returns false.
func decodeOpen(w http.ResponseWriter, r *http.Request) (keyVerifier, verifier []byte, ok bool) {
	var req struct {
		Verifier    string `json:"verifier"`
		KeyVerifier string `json:"key_verifier"`
	}
	if !decode(w, r, 1024, &req) {
		return nil, nil, false
	}
	verifier, ok = decodeVerifier(req.Verifier)
	keyVerifier, kok := decodeVerifier(req.KeyVerifier)
	if !ok || !kok {
		writeError(w, http.StatusBadRequest, "invalid_verifier")
		return nil, nil, false
	}
	return keyVerifier, verifier, true
}

func (a *api) openSecret(w http.ResponseWriter, r *http.Request) {
	keyVerifier, verifier, ok := decodeOpen(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	o, err := a.st.OpenSecret(r.Context(), id, keyVerifier, verifier, a.now())
	a.emitOpen(r, id, o, err, events.SecretOpened, events.SecretBurned)
	if err == nil {
		a.notify(o.NotifyEmail, events.SecretOpened, id)
	}
	writeOpened(w, o, err)
}

// emitOpen emits opened after a successful open, or burned when a wrong
// password used up the last attempt.
func (a *api) emitOpen(r *http.Request, id string, o store.Opened, err error, opened, burned string) {
	e := events.Event{OneTime: new(o.OneTime), HasFile: new(o.HasFile), ExpiresAt: new(o.ExpiresAt)}
	if opened == events.RequestOpened {
		e.OneTime = nil // a request's answer is always one-time
	}
	switch {
	case err == nil:
		a.emit(r, opened, id, e)
	case errors.Is(err, store.ErrBurnedAttempts):
		e.Reason = "attempts"
		a.emit(r, burned, id, e)
	}
}

// writeOpened answers an open; a request's answer also carries eph_pub.
func writeOpened(w http.ResponseWriter, o store.Opened, err error) {
	if err != nil {
		writeStoreError(w, err)
		return
	}
	resp := struct {
		Meta          string `json:"meta"`
		OneTime       bool   `json:"one_time"`
		FileSize      *int64 `json:"file_size,omitempty"`
		DownloadToken string `json:"download_token,omitempty"`
		EphPub        string `json:"eph_pub,omitempty"`
	}{Meta: b64.EncodeToString(o.Meta), OneTime: o.OneTime, DownloadToken: o.DownloadToken, EphPub: b64.EncodeToString(o.EphPub)}
	if o.HasFile {
		resp.FileSize = &o.FileSize
	}
	writeJSON(w, http.StatusOK, resp)
}

// rfc3339 formats t in UTC to the second, as status timestamps are shown.
func rfc3339(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func (a *api) secretStatus(w http.ResponseWriter, r *http.Request) {
	st, err := a.st.Status(r.Context(), r.PathValue("id"), r.Header.Get("X-Status-Token"), a.now())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	resp := struct {
		State          string  `json:"state"`
		CreatedAt      string  `json:"created_at"`
		ExpiresAt      string  `json:"expires_at"`
		OpenedAt       *string `json:"opened_at"`
		OpenCount      int     `json:"open_count"`
		OneTime        bool    `json:"one_time"`
		HasFile        bool    `json:"has_file"`
		FailedAttempts int     `json:"failed_attempts"`
		BurnReason     string  `json:"burn_reason,omitempty"`
	}{
		State: st.State, CreatedAt: rfc3339(st.CreatedAt), ExpiresAt: rfc3339(st.ExpiresAt),
		OpenCount: st.OpenCount, OneTime: st.OneTime, HasFile: st.HasFile,
		FailedAttempts: st.FailedAttempts, BurnReason: st.BurnReason,
	}
	if st.OpenedAt != nil {
		s := rfc3339(*st.OpenedAt)
		resp.OpenedAt = &s
	}
	writeJSON(w, http.StatusOK, resp)
}

// burnSecret destroys a pending or available secret. With a valid token it
// always succeeds; a secret that is already opened, expired, or burned is left
// as it is, and the client reads the outcome from status.
func (a *api) burnSecret(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, burned, err := a.st.Burn(r.Context(), id, r.Header.Get("X-Status-Token"), a.now())
	if burned { // even if a later cleanup step failed
		a.emit(r, events.SecretBurned, id, events.Event{OneTime: new(st.OneTime), HasFile: new(st.HasFile), ExpiresAt: new(st.ExpiresAt), Reason: "creator"})
	}
	if err != nil {
		writeStoreError(w, err)
		return
	}
	noContent(w)
}

func ptrValue[T any](p *T) T {
	var v T
	if p != nil {
		v = *p
	}
	return v
}

// authToken returns the token from an "Authorization: <scheme> <token>" header,
// or "" (which matches nothing) when the scheme differs.
func authToken(r *http.Request, scheme string) string {
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), scheme+" ")
	if tok == r.Header.Get("Authorization") {
		return ""
	}
	return tok
}

func noContent(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// uploadPart appends the next sequential part of a pending file upload.
func (a *api) uploadPart(w http.ResponseWriter, r *http.Request) {
	part, err := strconv.Atoi(r.PathValue("part"))
	if err != nil || part < 0 {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	// A part is up to 4 MiB; the server's ReadTimeout is sized for small JSON bodies.
	// Not every ResponseWriter supports deadlines; then the server default stays.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(partReadTimeout))
	body := http.MaxBytesReader(w, r.Body, maxPartBytes)
	err = a.st.AppendPart(r.Context(), r.PathValue("id"), authToken(r, "Upload"), part, body, a.now())
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		writeError(w, http.StatusRequestEntityTooLarge, "too_large")
		return
	}
	if err != nil {
		writeStoreError(w, err)
		return
	}
	noContent(w)
}

func (a *api) completeUpload(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	c, err := a.st.CompleteUpload(r.Context(), id, authToken(r, "Upload"), a.now)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if c.AnswerReady {
		a.answerReady(r, id, true, c.ExpiresAt, c.NotifyEmail)
	}
	noContent(w)
}

// fileWriter sets the download headers on the first write, so an error found
// before any byte is sent can still be answered with JSON.
type fileWriter struct {
	w       http.ResponseWriter
	started bool
}

func (fw *fileWriter) Write(p []byte) (int, error) {
	if !fw.started {
		fw.started = true
		fw.w.Header().Set("Content-Type", "application/octet-stream")
		fw.w.Header().Set("Cache-Control", "no-store")
	}
	return fw.w.Write(p)
}

// downloadFile streams a secret's encrypted file to the holder of a download token.
func (a *api) downloadFile(w http.ResponseWriter, r *http.Request) {
	fw := &fileWriter{w: w}
	err := a.st.ReadFile(r.Context(), r.PathValue("id"), authToken(r, "Download"), fw, a.now())
	switch {
	case err == nil:
	case errors.Is(err, store.ErrFileCleanup):
		// The client has the whole file; the sweeper retries the deletion.
		log.Printf("api: download: %v", err)
	case !fw.started:
		writeStoreError(w, err)
	default:
		// Abort the connection so the client sees a broken download, not a short one.
		log.Printf("api: download: %v", err)
		panic(http.ErrAbortHandler)
	}
}
