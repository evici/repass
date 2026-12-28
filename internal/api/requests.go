package api

import (
	"net/http"
	"time"

	"repass/internal/events"
	"repass/internal/store"
)

const keySize = 32 // X25519 public keys and the respond proof

func decodeKey(s string) ([]byte, bool) {
	v, err := b64.DecodeString(s)
	return v, err == nil && len(v) == keySize
}

func (a *api) createRequest(w http.ResponseWriter, r *http.Request) {
	if !a.gate(w, r) {
		return
	}
	var req struct {
		ExpiresIn    *int64  `json:"expires_in"`
		RespondProof string  `json:"respond_proof"`
		Label        *string `json:"label"`
		Notify       bool    `json:"notify"`
	}
	if !decode(w, r, a.metaBodyLimit(), &req) {
		return
	}
	var label []byte
	if req.Label != nil {
		var ok bool
		if label, ok = a.decodeMeta(w, *req.Label, 0); !ok { // labels have no password flag
			return
		}
	}
	proof, ok := decodeKey(req.RespondProof)
	if !ok {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	if req.ExpiresIn == nil || !a.validExpiry(*req.ExpiresIn) {
		writeError(w, http.StatusBadRequest, "invalid_expiry")
		return
	}
	now := a.now()
	expires := now.Add(time.Duration(*req.ExpiresIn) * time.Second)
	c, err := a.st.CreateRequest(r.Context(), store.NewRequest{Label: label, Proof: proof, ExpiresAt: expires, NotifyEmail: a.notifyEmail(r, req.Notify)}, now)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	a.emit(r, events.RequestCreated, c.ID, events.Event{ExpiresAt: &expires})
	writeJSON(w, http.StatusCreated, map[string]string{"id": c.ID, "manage_token": c.ManageToken, "expires_at": rfc3339(expires)})
}

// labelJSON returns a label for JSON, nil when there is none.
func labelJSON(label []byte) *string {
	if label == nil {
		return nil
	}
	s := b64.EncodeToString(label)
	return &s
}

// requestInfo is the responder's view of a request.
func (a *api) requestInfo(w http.ResponseWriter, r *http.Request) {
	req, err := a.st.RequestInfo(r.Context(), r.PathValue("id"), a.now())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Label     *string `json:"label,omitempty"`
		ExpiresAt string  `json:"expires_at"`
		State     string  `json:"state"`
	}{labelJSON(req.Label), rfc3339(req.ExpiresAt), req.State})
}

func (a *api) respond(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RespondProof string `json:"respond_proof"`
		EphPub       string `json:"eph_pub"`
		Meta         string `json:"meta"`
		Verifier     string `json:"verifier"`
		KeyVerifier  string `json:"key_verifier"`
		FileSize     *int64 `json:"file_size"`
	}
	if !decode(w, r, a.metaBodyLimit(), &req) {
		return
	}
	proof, ok := decodeKey(req.RespondProof)
	ephPub, eok := decodeKey(req.EphPub)
	if !ok || !eok {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	ns, ok := a.newSecret(w, req.Meta, req.Verifier, req.KeyVerifier, req.FileSize)
	if !ok {
		return
	}
	ns.EphPub = ephPub
	id := r.PathValue("id")
	ans, err := a.st.Respond(r.Context(), id, proof, ns, a.now)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	a.emit(r, events.RequestAnswered, id, events.Event{HasFile: new(ns.HasFile), ExpiresAt: new(ans.ExpiresAt)})
	if !ns.HasFile { // a file answer is ready once its upload completes
		a.answerReady(r, id, false, ans.ExpiresAt, ans.NotifyEmail)
	}
	resp := map[string]string{}
	if ans.UploadToken != "" {
		resp["upload_token"] = ans.UploadToken
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (a *api) openRequest(w http.ResponseWriter, r *http.Request) {
	keyVerifier, verifier, ok := decodeOpen(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	o, err := a.st.OpenRequest(r.Context(), id, r.Header.Get("X-Manage-Token"), keyVerifier, verifier, a.now())
	a.emitOpen(r, id, o, err, events.RequestOpened, events.RequestBurned)
	writeOpened(w, o, err)
}

// requestStatus is the requester's view, including eph_pub once answered so
// the requester can derive the verifiers needed to open the answer.
func (a *api) requestStatus(w http.ResponseWriter, r *http.Request) {
	req, err := a.st.RequestStatus(r.Context(), r.PathValue("id"), r.Header.Get("X-Manage-Token"), a.now())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	resp := struct {
		State      string  `json:"state"`
		Label      *string `json:"label,omitempty"`
		CreatedAt  string  `json:"created_at"`
		ExpiresAt  string  `json:"expires_at"`
		AnsweredAt *string `json:"answered_at"`
		OpenedAt   *string `json:"opened_at"`
		HasFile    bool    `json:"has_file"`
		EphPub     string  `json:"eph_pub,omitempty"`
	}{
		State: req.State, Label: labelJSON(req.Label), CreatedAt: rfc3339(req.CreatedAt), ExpiresAt: rfc3339(req.ExpiresAt),
		HasFile: req.HasFile, EphPub: b64.EncodeToString(req.EphPub),
	}
	if req.AnsweredAt != nil {
		s := rfc3339(*req.AnsweredAt)
		resp.AnsweredAt = &s
	}
	if req.OpenedAt != nil {
		s := rfc3339(*req.OpenedAt)
		resp.OpenedAt = &s
	}
	writeJSON(w, http.StatusOK, resp)
}

// burnRequest destroys an open or answered request; like burnSecret, a valid
// token always gets 204.
func (a *api) burnRequest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	req, burned, err := a.st.BurnRequest(r.Context(), id, r.Header.Get("X-Manage-Token"), a.now())
	if burned { // even if a later cleanup step failed
		a.emit(r, events.RequestBurned, id, events.Event{HasFile: new(req.HasFile), ExpiresAt: new(req.ExpiresAt), Reason: "creator"})
	}
	if err != nil {
		writeStoreError(w, err)
		return
	}
	noContent(w)
}
