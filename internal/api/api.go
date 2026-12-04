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
	"time"

	"repass/internal/store"
)

// Store is the part of the store the API uses.
type Store interface {
	CreateSecret(ctx context.Context, ns store.NewSecret, now time.Time) (store.Created, error)
	OpenSecret(ctx context.Context, id string, keyVerifier, verifier []byte, now time.Time) (store.Opened, error)
}

type Config struct {
	MaxTextBytes      int // largest accepted padded meta plaintext (envelope minus metaOverhead)
	AllowCustomExpiry bool
	MaxExpiry         time.Duration // upper bound for custom expiry
}

const (
	minExpiry    = 60 // seconds; lower bound for custom expiry
	metaVersion  = 0x01
	metaOverhead = 2 + 12 + 16 // version, flags, nonce, GCM tag
	maxMetaFlags = 0x01        // password
	verifierSize = 32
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
		writeError(w, http.StatusForbidden, "wrong_password")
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

func (a *api) config(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"max_text_bytes":      a.cfg.MaxTextBytes,
		"expiry_presets":      presets,
		"allow_custom_expiry": a.cfg.AllowCustomExpiry,
		"min_expiry":          minExpiry,
		"max_expiry":          int64(a.cfg.MaxExpiry / time.Second),
	})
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
	var req struct {
		ExpiresIn   *int64 `json:"expires_in"`
		OneTime     *bool  `json:"one_time"`
		Meta        string `json:"meta"`
		Verifier    string `json:"verifier"`
		KeyVerifier string `json:"key_verifier"`
	}
	// Room for the base64 meta plus the other fields.
	limit := int64(a.cfg.MaxTextBytes+metaOverhead)*4/3 + 1024
	if !decode(w, r, limit, &req) {
		return
	}
	meta, err := b64.DecodeString(req.Meta)
	switch {
	case err != nil:
		writeError(w, http.StatusBadRequest, "invalid_meta")
		return
	case len(meta)-metaOverhead > a.cfg.MaxTextBytes:
		writeError(w, http.StatusRequestEntityTooLarge, "too_large")
		return
	case len(meta) < metaOverhead || meta[0] != metaVersion || meta[1] > maxMetaFlags:
		writeError(w, http.StatusBadRequest, "invalid_meta")
		return
	}
	verifier, ok := decodeVerifier(req.Verifier)
	keyVerifier, kok := decodeVerifier(req.KeyVerifier)
	if !ok || !kok {
		writeError(w, http.StatusBadRequest, "invalid_verifier")
		return
	}
	if req.ExpiresIn == nil || !a.validExpiry(*req.ExpiresIn) {
		writeError(w, http.StatusBadRequest, "invalid_expiry")
		return
	}
	oneTime := req.OneTime == nil || *req.OneTime
	now := a.now()
	c, err := a.st.CreateSecret(r.Context(), store.NewSecret{
		Meta:        meta,
		Verifier:    verifier,
		KeyVerifier: keyVerifier,
		OneTime:     oneTime,
		ExpiresAt:   now.Add(time.Duration(*req.ExpiresIn) * time.Second),
	}, now)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": c.ID, "status_token": c.StatusToken})
}

func (a *api) openSecret(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Verifier    string `json:"verifier"`
		KeyVerifier string `json:"key_verifier"`
	}
	if !decode(w, r, 1024, &req) {
		return
	}
	verifier, ok := decodeVerifier(req.Verifier)
	keyVerifier, kok := decodeVerifier(req.KeyVerifier)
	if !ok || !kok {
		writeError(w, http.StatusBadRequest, "invalid_verifier")
		return
	}
	o, err := a.st.OpenSecret(r.Context(), r.PathValue("id"), keyVerifier, verifier, a.now())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	resp := struct {
		Meta          string `json:"meta"`
		OneTime       bool   `json:"one_time"`
		FileSize      *int64 `json:"file_size,omitempty"`
		DownloadToken string `json:"download_token,omitempty"`
	}{Meta: b64.EncodeToString(o.Meta), OneTime: o.OneTime, DownloadToken: o.DownloadToken}
	if o.HasFile {
		resp.FileSize = &o.FileSize
	}
	writeJSON(w, http.StatusOK, resp)
}
