// repass envelope format v1 (SPEC.md "Cryptographic format v1"), mirroring
// internal/envelope in Go. testdata/vectors/envelope.json pins both.
import { argon2id } from 'hash-wasm';

export type Bytes = Uint8Array<ArrayBuffer>;

const VERSION = 1;
const FLAG_PASSWORD = 0x01;
const KEY_SIZE = 32;
const NONCE_SIZE = 12;
const TAG_SIZE = 16;
const HEADER_SIZE = 8; // stream: version | nonce_prefix(7)
const MIN_PADDED = 256;
export const CHUNK_SIZE = 64 * 1024;

// Argon2id parameters are fixed by the format version (SPEC R5.3).
export const ARGON2 = {
    iterations: 3,
    memorySize: 64 * 1024,
    parallelism: 1,
    hashLength: 32,
} as const;

export type EnvelopeErrorKind = 'malformed' | 'decrypt' | 'password';

export class EnvelopeError extends Error {
    readonly kind: EnvelopeErrorKind;
    constructor(kind: EnvelopeErrorKind) {
        super(`envelope: ${kind}`);
        this.kind = kind;
    }
}

// ---- encoding helpers

const enc = new TextEncoder();
const utf8 = (s: string) => enc.encode(s) as Bytes;

export function random(n: number): Bytes {
    return crypto.getRandomValues(new Uint8Array(n));
}

export function toHex(b: Uint8Array): string {
    return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

export function fromHex(s: string): Bytes {
    if (!/^(?:[0-9a-f]{2})*$/i.test(s)) throw new EnvelopeError('malformed');
    return Uint8Array.from(s.match(/../g) ?? [], (h) => parseInt(h, 16)) as Bytes;
}

/** base64url without padding, as used in JSON and URLs. */
export function toB64(b: Uint8Array): string {
    let s = '';
    for (const x of b) s += String.fromCharCode(x);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromB64(s: string): Bytes {
    if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new EnvelopeError('malformed');
    const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0)) as Bytes;
}

function concat(...parts: ArrayLike<number>[]): Bytes {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let o = 0;
    for (const p of parts) {
        out.set(p, o);
        o += p.length;
    }
    return out;
}

// ---- primitives

async function hkdf(ikm: Bytes, salt: Bytes, info: string, n = 32): Promise<Bytes> {
    const k = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt, info: utf8(info) },
        k,
        n * 8,
    );
    return new Uint8Array(bits);
}

const empty = new Uint8Array(0) as Bytes;

function aesKey(raw: Bytes, usage: KeyUsage): Promise<CryptoKey> {
    return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, [usage]);
}

async function gcmSeal(key: CryptoKey, iv: Bytes, plain: Bytes, aad: Bytes): Promise<Bytes> {
    return new Uint8Array(
        await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, plain),
    );
}

async function gcmOpen(key: CryptoKey, iv: Bytes, ct: Bytes, aad: Bytes): Promise<Bytes> {
    try {
        return new Uint8Array(
            await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, ct),
        );
    } catch {
        throw new EnvelopeError('decrypt');
    }
}

// ---- keys

/** The secret shared through the link fragment. */
export interface Key {
    k: Bytes;
    password: boolean;
}

export function newKey(password: boolean): Key {
    return { k: random(KEY_SIZE), password };
}

/** base64url(header || K), 44 characters. */
export function keyToString(key: Key): string {
    return toB64(concat([(VERSION << 4) | (key.password ? FLAG_PASSWORD : 0)], key.k));
}

export function parseKey(s: string): Key {
    const raw = fromB64(s);
    if (
        raw.length !== 1 + KEY_SIZE ||
        raw[0] >> 4 !== VERSION ||
        (raw[0] & ~((VERSION << 4) | FLAG_PASSWORD)) !== 0
    ) {
        throw new EnvelopeError('malformed');
    }
    return { k: raw.slice(1), password: (raw[0] & FLAG_PASSWORD) !== 0 };
}

/** Per-secret working keys. verifier and keyVerifier go to the server; the rest never leave the client. */
export interface Keys {
    flags: number;
    meta: Bytes;
    file: Bytes;
    verifier: Bytes;
    keyVerifier: Bytes;
}

/** Computes Argon2id with the fixed v1 parameters. Swappable so callers can run it in a short-lived worker. */
export type Argon2 = (password: Bytes, salt: Bytes) => Promise<Bytes>;

export const argon2Local: Argon2 = async (password, salt) =>
    (await argon2id({ password, salt, ...ARGON2, outputType: 'binary' })) as Bytes;

/** Encodes a password as the UTF-8 of its NFC form (SPEC key derivation). */
export const passwordBytes = (password: string) => utf8(password.normalize('NFC'));

/** Derives the working keys. password must be non-empty exactly when key.password is set. */
export async function derive(
    key: Key,
    password: string,
    argon2: Argon2 = argon2Local,
): Promise<Keys> {
    if (key.password !== password.length > 0) throw new EnvelopeError('password');
    let ikm = key.k;
    if (key.password) {
        const salt = await hkdf(key.k, empty, 'repass/v1/salt', 16);
        ikm = concat(key.k, await argon2(passwordBytes(password), salt));
    }
    return deriveFrom(key.k, ikm, key.password ? FLAG_PASSWORD : 0);
}

async function deriveFrom(k: Bytes, ikm: Bytes, flags: number): Promise<Keys> {
    return {
        flags,
        meta: await hkdf(ikm, empty, 'repass/v1/meta'),
        file: await hkdf(ikm, empty, 'repass/v1/file'),
        verifier: await hkdf(ikm, empty, 'repass/v1/verifier'),
        keyVerifier: await hkdf(k, empty, 'repass/v1/key-verifier'),
    };
}

// ---- secret requests (X25519)

/** An X25519 private key with its raw public key. */
export interface RequestKey {
    privateKey: CryptoKey;
    publicKey: Bytes;
}

// WebCrypto cannot import a raw X25519 private key; PKCS#8 is this prefix plus the 32 bytes.
const PKCS8_X25519 = fromHex('302e020100300506032b656e04220420');

/** Generates a key pair, returning both halves as raw 32-byte values. */
export async function generateRequestKeyPair(): Promise<{ privateKey: Bytes; publicKey: Bytes }> {
    const kp = (await crypto.subtle.generateKey({ name: 'X25519' }, true, [
        'deriveBits',
    ])) as CryptoKeyPair;
    const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
    // Only the bare RFC 8410 form is this prefix plus 32 bytes; refuse any other
    // rather than put a wrong key into the inbox link.
    if (pkcs8.length !== PKCS8_X25519.length + 32 || PKCS8_X25519.some((b, i) => pkcs8[i] !== b)) {
        throw new Error('envelope: unexpected PKCS#8 export');
    }
    return {
        privateKey: pkcs8.slice(PKCS8_X25519.length),
        publicKey: new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey)),
    };
}

/** Imports a raw 32-byte X25519 private key (as carried in the inbox link). */
export async function importPrivateKey(raw: Bytes): Promise<RequestKey> {
    if (raw.length !== 32) throw new EnvelopeError('malformed');
    const privateKey = await crypto.subtle.importKey(
        'pkcs8',
        concat(PKCS8_X25519, raw),
        { name: 'X25519' },
        true,
        ['deriveBits'],
    );
    const jwk = await crypto.subtle.exportKey('jwk', privateKey);
    return { privateKey, publicKey: fromB64(jwk.x ?? '') };
}

async function requestKeys(
    priv: CryptoKey,
    pub: Bytes,
    ephPub: Bytes,
    reqPub: Bytes,
): Promise<Keys> {
    if (pub.length !== 32) throw new EnvelopeError('malformed');
    let shared: Bytes;
    try {
        const pk = await crypto.subtle.importKey('raw', pub, { name: 'X25519' }, false, []);
        shared = new Uint8Array(
            await crypto.subtle.deriveBits({ name: 'X25519', public: pk }, priv, 256),
        );
    } catch {
        throw new EnvelopeError('malformed');
    }
    if (shared.every((b) => b === 0)) throw new EnvelopeError('malformed'); // low-order point
    const k = await hkdf(shared, concat(ephPub, reqPub), 'repass/v1/request');
    return deriveFrom(k, k, 0);
}

/** Keys a responder encrypts with, from its ephemeral key and the requester's public key. */
export function responderKeys(eph: RequestKey, reqPub: Bytes): Promise<Keys> {
    return requestKeys(eph.privateKey, reqPub, eph.publicKey, reqPub);
}

/** The same keys on the requester side. */
export function requesterKeys(req: RequestKey, ephPub: Bytes): Promise<Keys> {
    return requestKeys(req.privateKey, ephPub, ephPub, req.publicKey);
}

/** Seals a request's label; it has no file key or verifier. */
export interface LabelKey {
    meta: Bytes;
}

export async function labelKey(reqPub: Bytes): Promise<LabelKey> {
    if (reqPub.length !== 32) throw new EnvelopeError('malformed');
    return { meta: await hkdf(reqPub, empty, 'repass/v1/request-label') };
}

export const sealLabel = (lk: LabelKey, plaintext: Bytes) => seal(lk.meta, 0, plaintext);
export const openLabel = (lk: LabelKey, env: Bytes) => open(lk.meta, 0, env);

/** What a responder presents to answer a request; the server stores its SHA-256. */
export async function respondProof(reqPub: Bytes): Promise<Bytes> {
    if (reqPub.length !== 32) throw new EnvelopeError('malformed');
    return hkdf(reqPub, empty, 'repass/v1/request-respond');
}

// ---- meta envelope: version | flags | nonce(12) | AES-GCM(padded plaintext), AAD = first 2 bytes

/** The padded size of an n-byte meta plaintext: max(256, next power of two ≥ n+1). */
export function paddedLength(n: number): number {
    let p = MIN_PADDED;
    while (p < n + 1) p *= 2;
    return p;
}

/** Appends 0x80 and zeros up to paddedLength. */
function pad(p: Bytes): Bytes {
    const out = new Uint8Array(paddedLength(p.length));
    out.set(p);
    out[p.length] = 0x80;
    return out;
}

function unpad(p: Bytes): Bytes {
    let i = p.length - 1;
    while (i >= 0 && p[i] === 0) i--;
    if (i < 0 || p[i] !== 0x80) throw new EnvelopeError('malformed');
    return p.slice(0, i);
}

async function seal(key: Bytes, flags: number, plaintext: Bytes): Promise<Bytes> {
    const nonce = random(NONCE_SIZE);
    const head = concat([VERSION, flags], nonce);
    return concat(
        head,
        await gcmSeal(await aesKey(key, 'encrypt'), nonce, pad(plaintext), head.slice(0, 2)),
    );
}

async function open(key: Bytes, flags: number, env: Bytes): Promise<Bytes> {
    if (env.length < 2 + NONCE_SIZE + TAG_SIZE || env[0] !== VERSION || env[1] !== flags) {
        throw new EnvelopeError('malformed');
    }
    const plain = await gcmOpen(
        await aesKey(key, 'decrypt'),
        env.slice(2, 14),
        env.slice(14),
        env.slice(0, 2),
    );
    return unpad(plain);
}

/** Pads and encrypts a meta envelope. */
export const sealMeta = (ks: Keys, plaintext: Bytes) => seal(ks.meta, ks.flags, plaintext);
export const openMeta = (ks: Keys, env: Bytes) => open(ks.meta, ks.flags, env);

// ---- file stream: header = version | prefix(7); chunks of CHUNK_SIZE plaintext,
// nonce = prefix | u32be(counter) | last(0|1), AAD = header. The last chunk is
// the one no byte follows.

function chunkNonce(header: Bytes, counter: number, last: boolean): Bytes {
    const n = new Uint8Array(NONCE_SIZE);
    n.set(header.subarray(1));
    new DataView(n.buffer).setUint32(7, counter);
    n[11] = last ? 1 : 0;
    return n;
}

const MAX_COUNTER = 0xffffffff;

/** Encrypts a plaintext byte stream into a file stream. */
export function encryptStream(ks: Keys): TransformStream<Bytes, Bytes> {
    const header = concat([VERSION], random(HEADER_SIZE - 1));
    const key = aesKey(ks.file, 'encrypt');
    const buf = new Uint8Array(CHUNK_SIZE);
    let len = 0;
    let counter = 0;
    const sealChunk = async (last: boolean) => {
        if (counter > MAX_COUNTER) throw new Error('envelope: stream too long');
        const ct = await gcmSeal(
            await key,
            chunkNonce(header, counter, last),
            buf.slice(0, len),
            header,
        );
        counter++;
        len = 0;
        return ct;
    };
    return new TransformStream({
        start(c) {
            c.enqueue(header.slice());
        },
        async transform(chunk, c) {
            for (let o = 0; o < chunk.length;) {
                // A full buffer is sealed only once more data arrives, so the final chunk is the one marked last.
                if (len === CHUNK_SIZE) c.enqueue(await sealChunk(false));
                const k = Math.min(CHUNK_SIZE - len, chunk.length - o);
                buf.set(chunk.subarray(o, o + k), len);
                len += k;
                o += k;
            }
        },
        async flush(c) {
            c.enqueue(await sealChunk(true));
        },
    });
}

/**
 * Decrypts a file stream. Each chunk is authenticated before it is emitted, but
 * truncation is only detected at the end: callers must discard all output
 * unless the stream completes without error (R8.6).
 */
export function decryptStream(ks: Keys): TransformStream<Bytes, Bytes> {
    const full = CHUNK_SIZE + TAG_SIZE;
    const key = aesKey(ks.file, 'decrypt');
    const header = new Uint8Array(HEADER_SIZE);
    let headerLen = 0;
    const buf = new Uint8Array(full + 1); // one chunk plus one look-ahead byte
    let len = 0;
    let counter = 0;
    const openChunk = async (size: number, last: boolean) => {
        if (counter > MAX_COUNTER) throw new EnvelopeError('decrypt');
        const plain = await gcmOpen(
            await key,
            chunkNonce(header, counter, last),
            buf.slice(0, size),
            header,
        );
        counter++;
        buf.copyWithin(0, size, len);
        len -= size;
        return plain;
    };
    return new TransformStream({
        async transform(chunk, c) {
            let o = 0;
            if (headerLen < HEADER_SIZE) {
                const k = Math.min(HEADER_SIZE - headerLen, chunk.length);
                header.set(chunk.subarray(0, k), headerLen);
                headerLen += k;
                o = k;
                if (headerLen === HEADER_SIZE && header[0] !== VERSION)
                    throw new EnvelopeError('malformed');
            }
            while (o < chunk.length) {
                const k = Math.min(full + 1 - len, chunk.length - o);
                buf.set(chunk.subarray(o, o + k), len);
                len += k;
                o += k;
                if (len === full + 1) c.enqueue(await openChunk(full, false));
            }
        },
        async flush(c) {
            if (headerLen < HEADER_SIZE) throw new EnvelopeError('malformed');
            c.enqueue(await openChunk(len, true));
        },
    });
}

/** The file stream length for n plaintext bytes: header, plus a tag per chunk, with at least one chunk. */
export function streamSize(n: number): number {
    return HEADER_SIZE + n + TAG_SIZE * Math.max(1, Math.ceil(n / CHUNK_SIZE));
}

/** Encrypts a File or Blob as a stream, never reading it whole into memory (R8.7). */
export function encryptFile(ks: Keys, file: Blob): ReadableStream<Bytes> {
    return (file.stream() as ReadableStream<Bytes>).pipeThrough(encryptStream(ks));
}
