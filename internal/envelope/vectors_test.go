package envelope

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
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

// invalidVector is an input every reader must reject with the given error:
// "malformed" (ErrMalformed) or "decrypt" (ErrDecrypt).
type invalidVector struct {
	Name      string `json:"name"`
	KeyString string `json:"key_string"`
	Hex       string `json:"hex"`
	Error     string `json:"error"`
}

type vectors struct {
	Comment        string          `json:"comment"`
	Pattern        string          `json:"stream_plaintext"`
	Keys           []keyVector     `json:"keys"`
	Meta           []metaVector    `json:"meta"`
	Streams        []streamVector  `json:"streams"`
	Request        requestVector   `json:"request"`
	InvalidKeys    []string        `json:"invalid_key_strings"`
	InvalidMeta    []invalidVector `json:"invalid_meta"`
	InvalidStreams []invalidVector `json:"invalid_streams"`
	LowOrder       []string        `json:"x25519_low_order_hex"`
}

// lowOrder are the X25519 public keys whose shared secret is all zeros for
// every private key; both request sides must reject them.
var lowOrder = []string{
	"0000000000000000000000000000000000000000000000000000000000000000",
	"0100000000000000000000000000000000000000000000000000000000000000",
	"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
	"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
}

func flip(b []byte, i int) []byte {
	out := bytes.Clone(b)
	out[(i+len(out))%len(out)] ^= 1
	return out
}

// sealChunk seals one stream chunk by hand, for streams no writer produces.
func sealChunk(ks Keys, header []byte, counter uint32, last bool, plain []byte) []byte {
	nonce := make([]byte, 12)
	copy(nonce, header[1:])
	binary.BigEndian.PutUint32(nonce[7:11], counter)
	if last {
		nonce[11] = 1
	}
	return gcm(ks.file).Seal(bytes.Clone(header), nonce, plain, header)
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
		Comment: "repass envelope v1 test vectors; see SPEC.md. All randomness is fixed via the *_hex nonce fields. Meta plaintexts are shown unpadded; the envelopes contain the padded form. Passwords are given as typed: implementations NFC-normalise them before UTF-8 encoding. invalid_* inputs must be rejected with the named error kind.",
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
		// The same password typed in NFD gives the same keys.
		{Key{K: [32]byte(seq(64, 32)), Password: true}, "pa\u0308sswo\u0308rd \u2713"},
	}
	for i, in := range inputs {
		ks, err := in.k.Derive(norm.NFC.Bytes([]byte(in.pw)))
		if err != nil {
			t.Fatal(err)
		}
		kv := keyVector{KeyString: in.k.String(), Password: in.pw, MetaKeyHex: h(ks.meta[:]), FileKeyHex: h(ks.file[:]), VerifierHex: h(ks.Verifier[:]), KeyVerHex: h(ks.KeyVerifier[:])}
		if in.k.Password {
			salt := expand(in.k.K[:], nil, "repass/v1/salt", 16)
			kv.SaltHex = h(salt)
			kv.Argon2Hex = h(argon2.IDKey(norm.NFC.Bytes([]byte(in.pw)), salt, argonTime, argonMemory, argonThreads, 32))
		}
		v.Keys = append(v.Keys, kv)
		if i == 3 {
			continue // the NFD input pins normalisation only
		}

		nonce := seq(100, 12)
		plain := `{"k":"text","text":"hunter2 ✓"}`
		env, err := ks.SealMeta(bytes.NewReader(nonce), []byte(plain))
		if err != nil {
			t.Fatal(err)
		}
		v.Meta = append(v.Meta, metaVector{in.k.String(), in.pw, h(nonce), plain, h(env)})
		if in.pw == "" {
			// Padding bucket edges (255 bytes pad to 256, 256 to 512), an empty
			// plaintext, and a file meta with a note.
			for _, plain := range []string{"", strings.Repeat("a", 255), strings.Repeat("a", 256),
				`{"k":"file","name":"report.pdf","type":"application/pdf","size":100,"note":"see page 2"}`} {
				env, err := ks.SealMeta(bytes.NewReader(nonce), []byte(plain))
				if err != nil {
					t.Fatal(err)
				}
				v.Meta = append(v.Meta, metaVector{in.k.String(), in.pw, h(nonce), plain, h(env)})
			}
			v.InvalidMeta = invalidMeta(ks, in.k.String(), env)
		}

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
			if in.pw == "" && n == 100 {
				v.InvalidStreams = invalidStreams(ks, in.k.String(), buf.Bytes())
			}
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

	good := append([]byte{0x10}, seq(0, 32)...)
	for _, raw := range [][]byte{
		append([]byte{0x12}, seq(0, 32)...), // unknown flag bit
		append([]byte{0x20}, seq(0, 32)...), // version 2
		append([]byte{0x00}, seq(0, 32)...), // version 0
		good[:32],                           // K one byte short (43 characters)
		append(bytes.Clone(good), 0),        // one byte long
	} {
		v.InvalidKeys = append(v.InvalidKeys, b64.EncodeToString(raw))
	}
	s := b64.EncodeToString(good)
	v.InvalidKeys = append(v.InvalidKeys,
		s+"=",      // padded
		s[:43]+"+", // standard-alphabet character
	)
	v.LowOrder = lowOrder
	return v
}

func invalidMeta(ks Keys, key string, env []byte) []invalidVector {
	// An authentic envelope whose plaintext lacks the 0x80 padding marker.
	head := append([]byte{version, ks.flags}, seq(100, 12)...)
	unpadded := gcm(ks.meta).Seal(bytes.Clone(head), head[2:], make([]byte, 256), head[:2])
	withFlags := bytes.Clone(env)
	withFlags[1] = flagPassword
	v2 := bytes.Clone(env)
	v2[0] = 2
	var out []invalidVector
	for _, c := range []struct {
		name string
		b    []byte
		err  string
	}{
		{"tag bit flipped", flip(env, -1), "decrypt"},
		{"ciphertext bit flipped", flip(env, 14), "decrypt"},
		{"nonce bit flipped", flip(env, 2), "decrypt"},
		{"tag truncated", env[:len(env)-1], "decrypt"},
		{"flags differ from the key", withFlags, "malformed"},
		{"version 2", v2, "malformed"},
		{"shorter than header and tag", env[:29], "malformed"},
		{"authentic but no padding marker", unpadded, "malformed"},
	} {
		out = append(out, invalidVector{c.name, key, hex.EncodeToString(c.b), c.err})
	}
	return out
}

func invalidStreams(ks Keys, key string, ct []byte) []invalidVector {
	header := ct[:headerSize]
	body := ct[headerSize:]
	plain := pattern(100)
	v2 := bytes.Clone(ct)
	v2[0] = 2
	var out []invalidVector
	for _, c := range []struct {
		name string
		b    []byte
		err  string
	}{
		{"last byte dropped", ct[:len(ct)-1], "decrypt"},
		{"trailing byte", append(bytes.Clone(ct), 0), "decrypt"},
		{"nonce prefix bit flipped", flip(ct, 3), "decrypt"},
		{"chunk bit flipped", flip(ct, headerSize), "decrypt"},
		{"version 2", v2, "malformed"},
		{"header only", bytes.Clone(header), "decrypt"},
		{"header cut short", ct[:headerSize-1], "malformed"},
		{"only chunk not marked last", sealChunk(ks, header, 0, false, plain), "decrypt"},
		{"only chunk has counter 1", sealChunk(ks, header, 1, true, plain), "decrypt"},
		{"chunk tag bit flipped", append(bytes.Clone(header), flip(body, -1)...), "decrypt"},
	} {
		out = append(out, invalidVector{c.name, key, hex.EncodeToString(c.b), c.err})
	}
	return out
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
	keys := func(s, pw string) Keys {
		t.Helper()
		k, err := ParseKey(s)
		if err != nil {
			t.Fatal(err)
		}
		ks, err := k.Derive(norm.NFC.Bytes([]byte(pw)))
		if err != nil {
			t.Fatal(err)
		}
		return ks
	}
	unhex := func(s string) []byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	kinds := map[string]error{"malformed": ErrMalformed, "decrypt": ErrDecrypt}
	for _, m := range v.Meta {
		ks := keys(m.KeyString, m.Password)
		env := unhex(m.EnvelopeHex)
		if got, err := ks.OpenMeta(env); err != nil || string(got) != m.Plaintext {
			t.Errorf("meta vector %s: %q, %v", m.KeyString, got, err)
		}
	}
	for _, s := range v.Streams {
		if s.CiphertextHex == "" {
			continue // only its hash is pinned; TestVectors covers it
		}
		ks := keys(s.KeyString, s.Password)
		if got, err := open(ks, unhex(s.CiphertextHex)); err != nil || !bytes.Equal(got, pattern(s.Size)) {
			t.Errorf("stream vector size %d: %v", s.Size, err)
		}
	}
	for _, m := range v.InvalidMeta {
		if _, err := keys(m.KeyString, "").OpenMeta(unhex(m.Hex)); !errors.Is(err, kinds[m.Error]) {
			t.Errorf("invalid meta %q: %v, want %s", m.Name, err, m.Error)
		}
	}
	for _, s := range v.InvalidStreams {
		if _, err := open(keys(s.KeyString, ""), unhex(s.Hex)); !errors.Is(err, kinds[s.Error]) {
			t.Errorf("invalid stream %q: %v, want %s", s.Name, err, s.Error)
		}
	}
	for _, s := range v.InvalidKeys {
		if _, err := ParseKey(s); !errors.Is(err, ErrMalformed) {
			t.Errorf("ParseKey(%q) = %v, want ErrMalformed", s, err)
		}
	}
	priv, _ := ecdh.X25519().NewPrivateKey(seq(1, 32))
	for _, p := range v.LowOrder {
		if _, err := ResponderKeys(priv, unhex(p)); !errors.Is(err, ErrMalformed) {
			t.Errorf("ResponderKeys(low-order %s) = %v", p, err)
		}
		if _, err := RequesterKeys(priv, unhex(p)); !errors.Is(err, ErrMalformed) {
			t.Errorf("RequesterKeys(low-order %s) = %v", p, err)
		}
	}
}
