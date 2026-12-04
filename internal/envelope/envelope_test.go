package envelope

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"strings"
	"testing"
)

func mustKeys(t *testing.T, password string) Keys {
	t.Helper()
	k, err := NewKey(rand.Reader, password != "")
	if err != nil {
		t.Fatal(err)
	}
	ks, err := k.Derive([]byte(password))
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

func TestKeyStringRoundTrip(t *testing.T) {
	for _, pw := range []bool{false, true} {
		k, err := NewKey(rand.Reader, pw)
		if err != nil {
			t.Fatal(err)
		}
		s := k.String()
		if len(s) != 44 {
			t.Fatalf("key string length = %d, want 44", len(s))
		}
		got, err := ParseKey(s)
		if err != nil || got != k {
			t.Fatalf("ParseKey(%q) = %v, %v", s, got, err)
		}
	}
}

func TestParseKeyRejectsMalformed(t *testing.T) {
	k, _ := NewKey(rand.Reader, false)
	good := k.String()
	bad := []string{"", good[:43], good + "A", "!" + good[1:], "IB" + good[2:] /* version 2 */}
	for _, s := range bad {
		if _, err := ParseKey(s); err == nil {
			t.Errorf("ParseKey(%q) succeeded, want error", s)
		}
	}
}

func TestDerivePasswordMismatch(t *testing.T) {
	withPw, _ := NewKey(rand.Reader, true)
	if _, err := withPw.Derive(nil); err == nil {
		t.Error("key requires password; Derive(nil) succeeded")
	}
	noPw, _ := NewKey(rand.Reader, false)
	if _, err := noPw.Derive([]byte("x")); err == nil {
		t.Error("key has no password; Derive(pw) succeeded")
	}
}

func TestMetaRoundTrip(t *testing.T) {
	for _, pw := range []string{"", "correct horse"} {
		ks := mustKeys(t, pw)
		env, err := ks.SealMeta(rand.Reader, []byte(`{"k":"text","text":"hunter2"}`))
		if err != nil {
			t.Fatal(err)
		}
		got, err := ks.OpenMeta(env)
		if err != nil || string(got) != `{"k":"text","text":"hunter2"}` {
			t.Fatalf("pw=%q: OpenMeta = %q, %v", pw, got, err)
		}
	}
}

func TestMetaWrongPasswordFails(t *testing.T) {
	k, _ := NewKey(rand.Reader, true)
	good, _ := k.Derive([]byte("right"))
	bad, _ := k.Derive([]byte("wrong"))
	if good.Verifier == bad.Verifier {
		t.Fatal("verifier does not depend on password")
	}
	env, _ := good.SealMeta(rand.Reader, []byte("x"))
	if _, err := bad.OpenMeta(env); err == nil {
		t.Fatal("OpenMeta with wrong password succeeded")
	}
}

func TestMetaTamperFails(t *testing.T) {
	ks := mustKeys(t, "")
	env, _ := ks.SealMeta(rand.Reader, []byte("secret"))
	for i := range env {
		c := bytes.Clone(env)
		c[i] ^= 0x01
		if _, err := ks.OpenMeta(c); err == nil {
			t.Errorf("flipping byte %d was not detected", i)
		}
	}
	for _, short := range [][]byte{nil, env[:2], env[:14], env[:len(env)-1]} {
		if _, err := ks.OpenMeta(short); err == nil {
			t.Errorf("truncated envelope (%d bytes) accepted", len(short))
		}
	}
}

func seal(t *testing.T, ks Keys, plain []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := ks.NewWriter(rand.Reader, &buf)
	if err != nil {
		t.Fatal(err)
	}
	// Write in odd-sized pieces so chunking does not depend on write boundaries.
	for p := plain; len(p) > 0; {
		n := min(len(p), 7777)
		if _, err := w.Write(p[:n]); err != nil {
			t.Fatal(err)
		}
		p = p[n:]
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func open(ks Keys, ct []byte) ([]byte, error) {
	r, err := ks.NewReader(bytes.NewReader(ct))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

func TestStreamRoundTrip(t *testing.T) {
	ks := mustKeys(t, "")
	for _, n := range []int{0, 1, ChunkSize - 1, ChunkSize, ChunkSize + 1, 3 * ChunkSize} {
		plain := pattern(n)
		ct := seal(t, ks, plain)
		chunks := max(1, (n+ChunkSize-1)/ChunkSize)
		if want := 8 + n + 16*chunks; len(ct) != want {
			t.Errorf("n=%d: ciphertext length %d, want %d", n, len(ct), want)
		}
		got, err := open(ks, ct)
		if err != nil || !bytes.Equal(got, plain) {
			t.Errorf("n=%d: round trip failed: %v", n, err)
		}
	}
}

func TestStreamTamperFails(t *testing.T) {
	ks := mustKeys(t, "")
	ct := seal(t, ks, pattern(2*ChunkSize+10))
	const c = ChunkSize + 16
	positions := []int{0, 3, 7, 8, 8 + c - 1, 8 + c, 8 + 2*c + 5, len(ct) - 1}
	for _, i := range positions {
		m := bytes.Clone(ct)
		m[i] ^= 0x80
		if _, err := open(ks, m); err == nil {
			t.Errorf("flipping byte %d was not detected", i)
		}
	}
}

func TestStreamTruncationReorderTrailing(t *testing.T) {
	ks := mustKeys(t, "")
	ct := seal(t, ks, pattern(3*ChunkSize))
	const c = ChunkSize + 16
	chunk := func(i int) []byte { return ct[8+i*c : 8+(i+1)*c] }
	cases := map[string][]byte{
		"empty":            nil,
		"header only":      ct[:8],
		"drop last chunk":  ct[:8+2*c],
		"cut mid chunk":    ct[:8+c+100],
		"trailing byte":    append(bytes.Clone(ct), 0),
		"swap chunks 0,1":  bytes.Join([][]byte{ct[:8], chunk(1), chunk(0), chunk(2)}, nil),
		"duplicate chunk0": bytes.Join([][]byte{ct[:8], chunk(0), chunk(0), chunk(1), chunk(2)}, nil),
	}
	for name, m := range cases {
		if _, err := open(ks, m); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestStreamWrongKeyFails(t *testing.T) {
	ct := seal(t, mustKeys(t, ""), pattern(10))
	if _, err := open(mustKeys(t, ""), ct); err == nil {
		t.Fatal("stream opened with another key")
	}
}

func TestRequestKeysAgree(t *testing.T) {
	req, _ := ecdh.X25519().GenerateKey(rand.Reader)
	eph, _ := ecdh.X25519().GenerateKey(rand.Reader)
	responder, err := ResponderKeys(eph, req.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	requester, err := RequesterKeys(req, eph.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if responder.Verifier != requester.Verifier {
		t.Fatal("verifiers differ")
	}
	env, _ := responder.SealMeta(rand.Reader, []byte("answer"))
	if got, err := requester.OpenMeta(env); err != nil || string(got) != "answer" {
		t.Fatalf("requester OpenMeta = %q, %v", got, err)
	}
}

func TestLabelKeys(t *testing.T) {
	req, _ := ecdh.X25519().GenerateKey(rand.Reader)
	env, err := LabelKeys(req.PublicKey().Bytes()).SealMeta(rand.Reader, []byte("db password"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(env, []byte("db password")) || strings.Contains(string(env), "password") {
		t.Fatal("label stored in clear")
	}
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if _, err := LabelKeys(other.PublicKey().Bytes()).OpenMeta(env); err == nil {
		t.Fatal("label opened with another public key")
	}
	if got, err := LabelKeys(req.PublicKey().Bytes()).OpenMeta(env); err != nil || string(got) != "db password" {
		t.Fatalf("OpenMeta = %q, %v", got, err)
	}
}
