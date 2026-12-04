package envelope

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"testing"

	"golang.org/x/crypto/argon2"
)

// The vectors pin the v1 wire format for other implementations (the web
// client). Regenerate only for an intentional format change:
//
//	go test ./internal/envelope -run TestVectors -update
var update = flag.Bool("update", false, "rewrite testdata/vectors/envelope.json")

const vectorsPath = "../../testdata/vectors/envelope.json"

type keyVector struct {
	KeyString   string `json:"key_string"`
	Password    string `json:"password"`
	MetaKeyHex  string `json:"meta_key_hex"`
	FileKeyHex  string `json:"file_key_hex"`
	VerifierHex string `json:"verifier_hex"`
	KeyVerHex   string `json:"key_verifier_hex"`
	// Intermediates, present only with a password.
	SaltHex   string `json:"argon2_salt_hex,omitempty"`
	Argon2Hex string `json:"argon2_output_hex,omitempty"`
}

type metaVector struct {
	KeyString   string `json:"key_string"`
	Password    string `json:"password"`
	NonceHex    string `json:"nonce_hex"`
	Plaintext   string `json:"plaintext"`
	EnvelopeHex string `json:"envelope_hex"`
}

type streamVector struct {
	KeyString      string `json:"key_string"`
	Password       string `json:"password"`
	NoncePrefixHex string `json:"nonce_prefix_hex"`
	Size           int    `json:"size"`
	CiphertextSHA  string `json:"ciphertext_sha256_hex"`
	CiphertextHex  string `json:"ciphertext_hex,omitempty"`
}

type requestVector struct {
	ReqPrivHex  string `json:"req_priv_hex"`
	ReqPubHex   string `json:"req_pub_hex"`
	EphPrivHex  string `json:"eph_priv_hex"`
	EphPubHex   string `json:"eph_pub_hex"`
	SharedHex   string `json:"shared_hex"`
	KHex        string `json:"k_hex"`
	MetaKeyHex  string `json:"meta_key_hex"`
	FileKeyHex  string `json:"file_key_hex"`
	VerifierHex string `json:"verifier_hex"`
	KeyVerHex   string `json:"key_verifier_hex"`
	ProofHex    string `json:"respond_proof_hex"`
	NonceHex    string `json:"nonce_hex"`
	Plaintext   string `json:"plaintext"`
	EnvelopeHex string `json:"envelope_hex"`
	Label       struct {
		NonceHex    string `json:"nonce_hex"`
		Plaintext   string `json:"plaintext"`
		MetaKeyHex  string `json:"meta_key_hex"`
		EnvelopeHex string `json:"envelope_hex"`
	} `json:"label"`
}

type vectors struct {
	Comment string         `json:"comment"`
	Pattern string         `json:"stream_plaintext"`
	Keys    []keyVector    `json:"keys"`
	Meta    []metaVector   `json:"meta"`
	Streams []streamVector `json:"streams"`
	Request requestVector  `json:"request"`
}

func seq(start, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(start + i)
	}
	return b
}

func buildVectors(t *testing.T) vectors {
	h := hex.EncodeToString
	v := vectors{
		Comment: "repass envelope v1 test vectors; see SPEC.md. All randomness is fixed via the *_hex nonce fields. Meta plaintexts are shown unpadded; the envelopes contain the padded form.",
		Pattern: "byte i of the plaintext is i % 251",
	}
	inputs := []struct {
		k  Key
		pw string
	}{
		{Key{K: [32]byte(seq(0, 32))}, ""},
		{Key{K: [32]byte(seq(32, 32)), Password: true}, "correct horse battery staple"},
		// Passwords are the UTF-8 bytes of the NFC-normalised string.
		{Key{K: [32]byte(seq(64, 32)), Password: true}, "p\u00e4ssw\u00f6rd \u2713"},
	}
	for _, in := range inputs {
		ks, err := in.k.Derive([]byte(in.pw))
		if err != nil {
			t.Fatal(err)
		}
		kv := keyVector{KeyString: in.k.String(), Password: in.pw, MetaKeyHex: h(ks.meta[:]), FileKeyHex: h(ks.file[:]), VerifierHex: h(ks.Verifier[:]), KeyVerHex: h(ks.KeyVerifier[:])}
		if in.k.Password {
			salt := expand(in.k.K[:], nil, "repass/v1/salt", 16)
			kv.SaltHex = h(salt)
			kv.Argon2Hex = h(argon2.IDKey([]byte(in.pw), salt, argonTime, argonMemory, argonThreads, 32))
		}
		v.Keys = append(v.Keys, kv)

		nonce := seq(100, 12)
		plain := `{"k":"text","text":"hunter2 ✓"}`
		env, err := ks.SealMeta(bytes.NewReader(nonce), []byte(plain))
		if err != nil {
			t.Fatal(err)
		}
		v.Meta = append(v.Meta, metaVector{in.k.String(), in.pw, h(nonce), plain, h(env)})

		sizes := []int{0, 1, 100}
		if in.pw == "" {
			sizes = append(sizes, ChunkSize, ChunkSize+1, 2*ChunkSize+7)
		}
		for _, n := range sizes {
			prefix := seq(200, 7)
			var buf bytes.Buffer
			w, err := ks.NewWriter(bytes.NewReader(prefix), &buf)
			if err != nil {
				t.Fatal(err)
			}
			w.Write(pattern(n))
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(buf.Bytes())
			sv := streamVector{in.k.String(), in.pw, h(prefix), n, h(sum[:]), ""}
			if n <= 100 {
				sv.CiphertextHex = h(buf.Bytes())
			}
			v.Streams = append(v.Streams, sv)
		}
	}

	req, _ := ecdh.X25519().NewPrivateKey(seq(1, 32))
	eph, _ := ecdh.X25519().NewPrivateKey(seq(33, 32))
	ks, err := ResponderKeys(eph, req.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	r := &v.Request
	r.ReqPrivHex, r.ReqPubHex = h(req.Bytes()), h(req.PublicKey().Bytes())
	r.EphPrivHex, r.EphPubHex = h(eph.Bytes()), h(eph.PublicKey().Bytes())
	shared, _ := eph.ECDH(req.PublicKey())
	r.SharedHex = h(shared)
	r.KHex = h(expand(shared, append(eph.PublicKey().Bytes(), req.PublicKey().Bytes()...), "repass/v1/request", 32))
	r.MetaKeyHex, r.FileKeyHex, r.VerifierHex = h(ks.meta[:]), h(ks.file[:]), h(ks.Verifier[:])
	proof := RespondProof(req.PublicKey().Bytes())
	r.KeyVerHex, r.ProofHex = h(ks.KeyVerifier[:]), h(proof[:])
	r.NonceHex, r.Plaintext = h(seq(150, 12)), `{"k":"text","text":"the answer"}`
	env, _ := ks.SealMeta(bytes.NewReader(seq(150, 12)), []byte(r.Plaintext))
	r.EnvelopeHex = h(env)
	lk := NewLabelKey(req.PublicKey().Bytes())
	r.Label.NonceHex, r.Label.Plaintext, r.Label.MetaKeyHex = h(seq(170, 12)), "Production DB password", h(lk.ks.meta[:])
	lenv, _ := lk.Seal(bytes.NewReader(seq(170, 12)), []byte(r.Label.Plaintext))
	r.Label.EnvelopeHex = h(lenv)
	return v
}

func TestVectors(t *testing.T) {
	got, err := json.MarshalIndent(buildVectors(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if *update {
		if err := os.WriteFile(vectorsPath, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("envelope output differs from testdata/vectors/envelope.json: the wire format changed")
	}
}

// TestVectorsDecrypt checks the committed vectors decrypt, independently of how
// they were produced.
func TestVectorsDecrypt(t *testing.T) {
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	for _, m := range v.Meta {
		k, err := ParseKey(m.KeyString)
		if err != nil {
			t.Fatal(err)
		}
		ks, _ := k.Derive([]byte(m.Password))
		env, _ := hex.DecodeString(m.EnvelopeHex)
		if got, err := ks.OpenMeta(env); err != nil || string(got) != m.Plaintext {
			t.Errorf("meta vector %s: %q, %v", m.KeyString, got, err)
		}
	}
	for _, s := range v.Streams {
		if s.CiphertextHex == "" {
			continue
		}
		k, _ := ParseKey(s.KeyString)
		ks, _ := k.Derive([]byte(s.Password))
		ct, _ := hex.DecodeString(s.CiphertextHex)
		if got, err := open(ks, ct); err != nil || !bytes.Equal(got, pattern(s.Size)) {
			t.Errorf("stream vector size %d: %v", s.Size, err)
		}
	}
}
