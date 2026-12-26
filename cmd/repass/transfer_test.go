package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"

	"repass/internal/envelope"
)

// testdata/vectors/transfer.json holds the CLI and the web client to the same
// upload behaviour, and the server to the errors they classify.
func TestSharedUploadContract(t *testing.T) {
	var shared struct {
		MaxPartBytes int            `json:"max_part_bytes"`
		Errors       map[string]int `json:"errors"`
		Uploads      []struct {
			Name    string   `json:"name"`
			Replies []string `json:"replies"`
			OK      bool     `json:"ok"`
		} `json:"uploads"`
	}
	raw, err := os.ReadFile("../../testdata/vectors/transfer.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &shared); err != nil {
		t.Fatal(err)
	}
	if len(shared.Uploads) == 0 {
		t.Fatal("no upload cases")
	}
	key, err := envelope.NewKey(rand.Reader, false)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := key.Derive(nil)
	if err != nil {
		t.Fatal(err)
	}

	// send uploads size bytes, answering part requests with replies in order. It
	// returns the method and path of every request, and the body of every part request.
	const put, complete = "PUT /api/secrets/sid/file/", "POST /api/secrets/sid/file/complete"
	send := func(t *testing.T, size int, replies []string) (requests []string, parts [][]byte, err error) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read the body: %v", err)
			}
			request := r.Method + " " + r.URL.Path
			requests = append(requests, request)
			if request == complete {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			parts = append(parts, body)
			reply := "not_found" // for a request too many
			if len(parts) <= len(replies) {
				reply = replies[len(parts)-1]
			}
			switch reply {
			case "stored":
				w.WriteHeader(http.StatusNoContent)
			case "network":
				panic(http.ErrAbortHandler)
			default:
				w.WriteHeader(shared.Errors[reply])
				json.NewEncoder(w).Encode(map[string]string{"error": reply})
			}
		}))
		err = upload(context.Background(), srv.Client(), srv.URL+"/api/secrets/sid", "synthetic", ks, bytes.NewReader(make([]byte, size)))
		srv.Close() // waits for the handlers
		return requests, parts, err
	}

	t.Run("a full part", func(t *testing.T) {
		requests, parts, err := send(t, 65*envelope.ChunkSize, []string{"stored", "stored"})
		if want := []string{put + "0", put + "1", complete}; err != nil || !slices.Equal(requests, want) {
			t.Fatalf("requests = %q, %v; want %q", requests, err, want)
		}
		if len(parts[0]) != shared.MaxPartBytes {
			t.Fatalf("first part is %d bytes, want %d", len(parts[0]), shared.MaxPartBytes)
		}
	})
	for _, c := range shared.Uploads {
		t.Run(c.Name, func(t *testing.T) {
			requests, parts, err := send(t, 10, c.Replies)
			want := slices.Repeat([]string{put + "0"}, len(c.Replies))
			if c.OK {
				want = append(want, complete)
			}
			if !slices.Equal(requests, want) {
				t.Fatalf("requests = %q, want %q", requests, want)
			}
			for i, part := range parts {
				if len(part) <= 10 || !bytes.Equal(part, parts[0]) {
					t.Errorf("attempt %d sent %d bytes that are not the sealed part", i, len(part))
				}
			}
			if c.OK {
				if err != nil {
					t.Fatalf("err = %v, want success", err)
				}
				return
			}
			last := c.Replies[len(c.Replies)-1]
			var ae *apiError
			if !errors.As(err, &ae) || ae.code != last || ae.status != shared.Errors[last] {
				t.Fatalf("err = %v, want %s", err, last)
			}
		})
	}
}
