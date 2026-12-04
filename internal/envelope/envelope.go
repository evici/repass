// Package envelope implements the repass v1 client-side encryption format
// (SPEC.md, "Cryptographic format v1"). The server never imports it; the CLI
// and tests do, and testdata/vectors/envelope.json pins it for the web client.
package envelope

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
)

const (
	version   = 1
	KeySize   = 32
	ChunkSize = 64 * 1024

	flagPassword = 0x01

	// Argon2id parameters are fixed by the format version; they are never read
	// from attacker-controlled input.
	argonTime    = 3
	argonMemory  = 64 * 1024 // KiB
	argonThreads = 1
)

var (
	ErrDecrypt   = errors.New("envelope: decryption failed")
	ErrMalformed = errors.New("envelope: malformed input")
	ErrPassword  = errors.New("envelope: password presence does not match key")
)

var b64 = base64.RawURLEncoding

// Key is the secret shared through the link fragment.
type Key struct {
	K        [KeySize]byte
	Password bool // the secret also requires a password
}

// NewKey draws a fresh random key.
func NewKey(rand io.Reader, password bool) (Key, error) {
	k := Key{Password: password}
	_, err := io.ReadFull(rand, k.K[:])
	return k, err
}

func (k Key) header() byte {
	h := byte(version << 4)
	if k.Password {
		h |= flagPassword
	}
	return h
}

// String encodes the key as base64url(header || K), 44 characters.
func (k Key) String() string {
	return b64.EncodeToString(append([]byte{k.header()}, k.K[:]...))
}

// ParseKey decodes a key string produced by String.
func ParseKey(s string) (Key, error) {
	raw, err := b64.DecodeString(s)
	if err != nil || len(raw) != 1+KeySize || raw[0]>>4 != version || raw[0]&^(version<<4|flagPassword) != 0 {
		return Key{}, ErrMalformed
	}
	k := Key{Password: raw[0]&flagPassword != 0}
	copy(k.K[:], raw[1:])
	return k, nil
}

// Keys are the per-secret working keys derived from a Key (and password).
type Keys struct {
	flags       byte
	meta        [32]byte
	file        [32]byte
	Verifier    [32]byte // sent to the server to prove possession; never encrypts anything
	KeyVerifier [32]byte // like Verifier, but from K alone: tells a wrong key from a wrong password
}

// Derive computes the working keys. password must be non-empty exactly when
// k.Password is set; it is NFC-normalised first, as the web client does.
func (k Key) Derive(password []byte) (Keys, error) {
	password = norm.NFC.Bytes(password)
	if k.Password != (len(password) > 0) {
		return Keys{}, ErrPassword
	}
	ikm := k.K[:]
	var flags byte
	if k.Password {
		flags = flagPassword
		salt := expand(k.K[:], nil, "repass/v1/salt", 16)
		ikm = append(ikm[:len(ikm):len(ikm)], argon2.IDKey(password, salt, argonTime, argonMemory, argonThreads, 32)...)
	}
	return deriveFrom(k.K[:], ikm, flags), nil
}

func deriveFrom(k, ikm []byte, flags byte) Keys {
	ks := Keys{flags: flags}
	copy(ks.KeyVerifier[:], expand(k, nil, "repass/v1/key-verifier", 32))
	copy(ks.meta[:], expand(ikm, nil, "repass/v1/meta", 32))
	copy(ks.file[:], expand(ikm, nil, "repass/v1/file", 32))
	copy(ks.Verifier[:], expand(ikm, nil, "repass/v1/verifier", 32))
	return ks
}

func expand(secret, salt []byte, info string, n int) []byte {
	out, err := hkdf.Key(sha256.New, secret, salt, info, n)
	if err != nil {
		panic(err) // only possible for n > 255*32
	}
	return out
}

// ResponderKeys derives the keys a secret-request responder encrypts with,
// from its ephemeral private key and the requester's public key.
func ResponderKeys(eph *ecdh.PrivateKey, reqPub []byte) (Keys, error) {
	pub, err := ecdh.X25519().NewPublicKey(reqPub)
	if err != nil {
		return Keys{}, ErrMalformed
	}
	return requestKeys(eph, pub, eph.PublicKey().Bytes(), reqPub)
}

// RequesterKeys derives the same keys on the requester side.
func RequesterKeys(req *ecdh.PrivateKey, ephPub []byte) (Keys, error) {
	pub, err := ecdh.X25519().NewPublicKey(ephPub)
	if err != nil {
		return Keys{}, ErrMalformed
	}
	return requestKeys(req, pub, ephPub, req.PublicKey().Bytes())
}

func requestKeys(priv *ecdh.PrivateKey, pub *ecdh.PublicKey, ephPub, reqPub []byte) (Keys, error) {
	shared, err := priv.ECDH(pub)
	if err != nil {
		return Keys{}, ErrMalformed // low-order point
	}
	salt := append(append([]byte{}, ephPub...), reqPub...)
	k := expand(shared, salt, "repass/v1/request", 32)
	return deriveFrom(k, k, 0), nil
}

// RespondProof is what a responder presents to answer a secret request. The
// server stores only its SHA-256, so answering needs the responder link
// (which carries reqPub), not just the request id.
func RespondProof(reqPub []byte) ([32]byte, error) {
	if len(reqPub) != 32 {
		return [32]byte{}, ErrMalformed
	}
	return [32]byte(expand(reqPub, nil, "repass/v1/request-respond", 32)), nil
}

// LabelKey seals a secret request's label. Only holders of the responder link
// (which carries reqPub) can read it. It is a separate type from Keys because
// it has no file key or verifier.
type LabelKey struct{ ks Keys }

func NewLabelKey(reqPub []byte) (LabelKey, error) {
	var lk LabelKey
	if len(reqPub) != 32 {
		return lk, ErrMalformed
	}
	copy(lk.ks.meta[:], expand(reqPub, nil, "repass/v1/request-label", 32))
	return lk, nil
}

// Seal encrypts a label in the meta envelope format.
func (lk LabelKey) Seal(rand io.Reader, plaintext []byte) ([]byte, error) {
	return lk.ks.SealMeta(rand, plaintext)
}

// Open decrypts a label sealed by Seal.
func (lk LabelKey) Open(env []byte) ([]byte, error) { return lk.ks.OpenMeta(env) }

func gcm(key [32]byte) cipher.AEAD {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead
}

// minPadded is the smallest padded meta plaintext; see pad.
const minPadded = 256

// pad appends 0x80 and zeros up to max(minPadded, next power of two ≥ len+1),
// so the envelope reveals only a size bucket.
func pad(p []byte) []byte {
	n := minPadded
	for n < len(p)+1 {
		n *= 2
	}
	out := make([]byte, n)
	copy(out, p)
	out[len(p)] = 0x80
	return out
}

func unpad(p []byte) ([]byte, bool) {
	i := len(p) - 1
	for i >= 0 && p[i] == 0 {
		i--
	}
	if i < 0 || p[i] != 0x80 {
		return nil, false
	}
	return p[:i], true
}

// SealMeta pads and encrypts a meta envelope: version | flags | nonce(12) | ciphertext.
func (ks Keys) SealMeta(rand io.Reader, plaintext []byte) ([]byte, error) {
	plaintext = pad(plaintext)
	out := make([]byte, 2+12, 2+12+len(plaintext)+16)
	out[0], out[1] = version, ks.flags
	if _, err := io.ReadFull(rand, out[2:14]); err != nil {
		return nil, err
	}
	return gcm(ks.meta).Seal(out, out[2:14], plaintext, out[:2]), nil
}

// OpenMeta decrypts a meta envelope.
func (ks Keys) OpenMeta(env []byte) ([]byte, error) {
	if len(env) < 2+12+16 || env[0] != version || env[1] != ks.flags {
		return nil, ErrMalformed
	}
	plain, err := gcm(ks.meta).Open(nil, env[2:14], env[14:], env[:2])
	if err != nil {
		return nil, ErrDecrypt
	}
	if plain, ok := unpad(plain); ok {
		return plain, nil
	}
	return nil, ErrMalformed
}
