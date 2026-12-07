import { afterEach, describe, expect, it, vi } from 'vitest';
import vectors from '../../../testdata/vectors/envelope.json';
import {
    argon2Local,
    type Bytes,
    CHUNK_SIZE,
    decryptStream,
    derive,
    encryptFile,
    encryptStream,
    EnvelopeError,
    fromHex,
    generateRequestKeyPair,
    importPrivateKey,
    keyToString,
    labelKey,
    newKey,
    openLabel,
    openMeta,
    parseKey,
    passwordBytes,
    requesterKeys,
    respondProof,
    responderKeys,
    sealLabel,
    sealMeta,
    streamSize,
    toHex,
} from './envelope';

const utf8 = (s: string) => new TextEncoder().encode(s) as Bytes;
const text = (b: Uint8Array) => new TextDecoder().decode(b);

// byte i of the plaintext is i % 251
const pattern = (n: number) => Uint8Array.from({ length: n }, (_, i) => i % 251) as Bytes;

async function collect(stream: ReadableStream<Bytes>): Promise<Bytes> {
    const parts: Uint8Array[] = [];
    for await (const p of stream) parts.push(p);
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let o = 0;
    for (const p of parts) {
        out.set(p, o);
        o += p.length;
    }
    return out as Bytes;
}

// A stream of data split into pieces of the given size, so chunking must not
// depend on input boundaries.
function source(data: Bytes, piece = 7777): ReadableStream<Bytes> {
    let o = 0;
    return new ReadableStream({
        pull(c) {
            if (o >= data.length) return c.close();
            c.enqueue(data.slice(o, o + piece));
            o += piece;
        },
    });
}

const encrypt = (keys: Awaited<ReturnType<typeof derive>>, data: Bytes) =>
    collect(source(data).pipeThrough(encryptStream(keys)));

/** Runs f with crypto.getRandomValues returning bytes once, to reproduce a vector's fixed nonce. */
async function withRandom<T>(bytes: Bytes, f: () => Promise<T>): Promise<T> {
    const spy = vi
        .spyOn(crypto, 'getRandomValues')
        .mockImplementationOnce((a: ArrayBufferView<ArrayBuffer>) => {
            expect((a as Uint8Array).length).toBe(bytes.length);
            (a as Uint8Array).set(bytes);
            return a;
        });
    try {
        const out = await f();
        expect(spy).toHaveBeenCalledTimes(1);
        return out;
    } finally {
        spy.mockRestore();
    }
}
const decrypt = (keys: Awaited<ReturnType<typeof derive>>, ct: Bytes, piece?: number) =>
    collect(source(ct, piece).pipeThrough(decryptStream(keys)));

async function sha256(b: Bytes) {
    return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', b)));
}

describe('vectors', () => {
    it('derives every key vector', async () => {
        for (const v of vectors.keys) {
            const key = parseKey(v.key_string);
            expect(keyToString(key)).toBe(v.key_string);
            const ks = await derive(key, v.password);
            expect(toHex(ks.meta)).toBe(v.meta_key_hex);
            expect(toHex(ks.file)).toBe(v.file_key_hex);
            expect(toHex(ks.verifier)).toBe(v.verifier_hex);
            expect(toHex(ks.keyVerifier)).toBe(v.key_verifier_hex);
            if (v.argon2_salt_hex) {
                const out = await argon2Local(
                    passwordBytes(v.password),
                    fromHex(v.argon2_salt_hex),
                );
                expect(toHex(out)).toBe(v.argon2_output_hex);
            }
        }
    });

    it('seals and opens every meta vector', async () => {
        for (const v of vectors.meta) {
            const ks = await derive(parseKey(v.key_string), v.password);
            const env = await withRandom(fromHex(v.nonce_hex), () =>
                sealMeta(ks, utf8(v.plaintext)),
            );
            expect(toHex(env)).toBe(v.envelope_hex);
            expect(text(await openMeta(ks, fromHex(v.envelope_hex)))).toBe(v.plaintext);
        }
    });

    it('encrypts and decrypts every stream vector', async () => {
        for (const v of vectors.streams) {
            const ks = await derive(parseKey(v.key_string), v.password);
            const ct = await withRandom(fromHex(v.nonce_prefix_hex), () =>
                encrypt(ks, pattern(v.size)),
            );
            expect(await sha256(ct), `size ${v.size}`).toBe(v.ciphertext_sha256_hex);
            if (v.ciphertext_hex) expect(toHex(ct)).toBe(v.ciphertext_hex);
            expect(await decrypt(ks, ct)).toEqual(pattern(v.size));
        }
    });

    it('reproduces the secret-request vector', async () => {
        const r = vectors.request;
        const req = await importPrivateKey(fromHex(r.req_priv_hex));
        const eph = await importPrivateKey(fromHex(r.eph_priv_hex));
        expect(toHex(req.publicKey)).toBe(r.req_pub_hex);
        expect(toHex(eph.publicKey)).toBe(r.eph_pub_hex);
        for (const ks of [
            await responderKeys(eph, fromHex(r.req_pub_hex)),
            await requesterKeys(req, fromHex(r.eph_pub_hex)),
        ]) {
            expect(toHex(ks.meta)).toBe(r.meta_key_hex);
            expect(toHex(ks.file)).toBe(r.file_key_hex);
            expect(toHex(ks.verifier)).toBe(r.verifier_hex);
            expect(toHex(ks.keyVerifier)).toBe(r.key_verifier_hex);
            expect(
                toHex(
                    await withRandom(fromHex(r.nonce_hex), () => sealMeta(ks, utf8(r.plaintext))),
                ),
            ).toBe(r.envelope_hex);
        }
        const lk = await labelKey(fromHex(r.req_pub_hex));
        expect(toHex(lk.meta)).toBe(r.label.meta_key_hex);
        expect(
            toHex(
                await withRandom(fromHex(r.label.nonce_hex), () =>
                    sealLabel(lk, utf8(r.label.plaintext)),
                ),
            ),
        ).toBe(r.label.envelope_hex);
        expect(text(await openLabel(lk, fromHex(r.label.envelope_hex)))).toBe(r.label.plaintext);
        expect(toHex(await respondProof(fromHex(r.req_pub_hex)))).toBe(r.respond_proof_hex);
    });
});

describe('request key checks', () => {
    afterEach(() => vi.restoreAllMocks());

    it('rejects a request public key that is not 32 bytes', async () => {
        for (const n of [0, 31, 33]) {
            await expect(respondProof(new Uint8Array(n)), `${n}`).rejects.toThrow(EnvelopeError);
            await expect(labelKey(new Uint8Array(n)), `${n}`).rejects.toThrow(EnvelopeError);
        }
    });

    it('refuses a private key export in an unexpected PKCS#8 form', async () => {
        const real = crypto.subtle.exportKey.bind(crypto.subtle);
        vi.spyOn(crypto.subtle, 'exportKey').mockImplementation(
            async (format: string, key: CryptoKey) => {
                const out = (await real(format as 'pkcs8', key)) as ArrayBuffer;
                return format === 'pkcs8'
                    ? new Uint8Array([...new Uint8Array(out), 0x81, 0x21, 0x00]).buffer
                    : out;
            },
        );
        await expect(generateRequestKeyPair()).rejects.toThrow();
    });
});

describe('invalid vectors', () => {
    const rejects = async (p: Promise<unknown>, kind: string, name: string) => {
        const err = await p.then(
            () => undefined,
            (e: unknown) => e,
        );
        expect(err, name).toBeInstanceOf(EnvelopeError);
        expect((err as EnvelopeError).kind, name).toBe(kind);
    };

    it('rejects every invalid key string', () => {
        for (const s of vectors.invalid_key_strings)
            expect(() => parseKey(s), s).toThrow(EnvelopeError);
    });

    it('rejects every invalid meta envelope with the named error', async () => {
        for (const v of vectors.invalid_meta) {
            const ks = await derive(parseKey(v.key_string), '');
            await rejects(openMeta(ks, fromHex(v.hex)), v.error, v.name);
        }
    });

    it('rejects every invalid stream with the named error', async () => {
        for (const v of vectors.invalid_streams) {
            const ks = await derive(parseKey(v.key_string), '');
            await rejects(decrypt(ks, fromHex(v.hex)), v.error, v.name);
        }
    });

    it('rejects low-order X25519 points on both request sides', async () => {
        const own = await importPrivateKey(fromHex(vectors.request.req_priv_hex));
        for (const p of vectors.x25519_low_order_hex) {
            await rejects(responderKeys(own, fromHex(p)), 'malformed', p);
            await rejects(requesterKeys(own, fromHex(p)), 'malformed', p);
        }
    });
});

describe('keys', () => {
    it('round-trips a fresh key string', () => {
        for (const pw of [false, true]) {
            const k = newKey(pw);
            const s = keyToString(k);
            expect(s).toHaveLength(44);
            expect(parseKey(s)).toEqual(k);
        }
    });

    it('rejects malformed key strings', () => {
        const good = keyToString(newKey(false));
        for (const bad of [
            '',
            good.slice(1),
            good + 'A',
            'IA' + good.slice(2),
            'Eg' + good.slice(2),
            good.replace(/.$/, '+'),
        ]) {
            expect(() => parseKey(bad), bad).toThrow();
        }
    });

    it('rejects a password mismatch with the key', async () => {
        await expect(derive(newKey(true), '')).rejects.toThrow();
        await expect(derive(newKey(false), 'pw')).rejects.toThrow();
    });

    it('normalises passwords to NFC', async () => {
        const k = newKey(true);
        const nfc = await derive(k, 'päss');
        const nfd = await derive(k, 'päss');
        expect(toHex(nfd.verifier)).toBe(toHex(nfc.verifier));
    });

    it('makes request keys that agree', async () => {
        const req = await generateRequestKeyPair();
        const eph = await generateRequestKeyPair();
        const a = await responderKeys(await importPrivateKey(eph.privateKey), req.publicKey);
        const b = await requesterKeys(await importPrivateKey(req.privateKey), eph.publicKey);
        expect(toHex(a.verifier)).toBe(toHex(b.verifier));
        expect(req.privateKey).toHaveLength(32);
    });
});

describe('meta', () => {
    it('pads to a size bucket and round-trips', async () => {
        const ks = await derive(newKey(false), '');
        for (const [n, bucket] of [
            [0, 256],
            [255, 256],
            [256, 512],
            [1000, 1024],
        ]) {
            const plain = new Uint8Array(n).fill(0x80) as Bytes;
            const env = await sealMeta(ks, plain);
            expect(env.length - 30).toBe(bucket);
            expect(await openMeta(ks, env)).toEqual(plain);
        }
    });

    it('rejects every single-bit flip and truncation', async () => {
        const ks = await derive(newKey(false), '');
        const env = await sealMeta(ks, utf8('secret'));
        for (const i of [0, 1, 2, 13, 14, 100, env.length - 1]) {
            const c = env.slice();
            c[i] ^= 1;
            await expect(openMeta(ks, c), `byte ${i}`).rejects.toThrow();
        }
        for (const n of [0, 2, 14, env.length - 1]) {
            await expect(openMeta(ks, env.slice(0, n))).rejects.toThrow();
        }
    });

    it('rejects authentic envelopes with bad padding', async () => {
        const ks = await derive(newKey(false), '');
        const key = await crypto.subtle.importKey('raw', ks.meta, 'AES-GCM', false, ['encrypt']);
        const padded = {
            'no marker': new Uint8Array(256),
            empty: new Uint8Array(0),
            'marker 0x01': Uint8Array.of(0x78, 1, 0, 0),
        };
        for (const [name, p] of Object.entries(padded)) {
            const head = Uint8Array.of(1, 0, ...new Uint8Array(12));
            const ct = new Uint8Array(
                await crypto.subtle.encrypt(
                    { name: 'AES-GCM', iv: head.slice(2), additionalData: head.slice(0, 2) },
                    key,
                    p,
                ),
            );
            const env = new Uint8Array([...head, ...ct]) as Bytes;
            await expect(openMeta(ks, env), name).rejects.toMatchObject({ kind: 'malformed' });
        }
    });

    it('reports a flags or version mismatch as malformed', async () => {
        const ks = await derive(newKey(false), '');
        const env = await sealMeta(ks, utf8('x'));
        for (const i of [0, 1]) {
            const c = env.slice();
            c[i] ^= 1;
            await expect(openMeta(ks, c)).rejects.toMatchObject({ kind: 'malformed' });
        }
    });

    it('fails with a wrong password', async () => {
        const k = newKey(true);
        const env = await sealMeta(await derive(k, 'right'), utf8('x'));
        await expect(openMeta(await derive(k, 'wrong'), env)).rejects.toThrow();
    });
});

describe('stream', () => {
    const sizes = [0, 1, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1, 3 * CHUNK_SIZE + 5];

    it('round-trips regardless of read sizes', async () => {
        const ks = await derive(newKey(false), '');
        for (const n of sizes) {
            const ct = await encrypt(ks, pattern(n));
            expect(ct.length).toBe(8 + n + 16 * Math.max(1, Math.ceil(n / CHUNK_SIZE)));
            for (const piece of [3, 1000, CHUNK_SIZE + 16, 1 << 20]) {
                if (piece === 3 && n > CHUNK_SIZE + 1) continue; // keep the run short
                expect(await decrypt(ks, ct, piece), `size ${n} piece ${piece}`).toEqual(
                    pattern(n),
                );
            }
        }
    });

    it('rejects tampering, truncation, reordering and trailing data', async () => {
        const ks = await derive(newKey(false), '');
        const full = CHUNK_SIZE + 16;
        const ct = await encrypt(ks, pattern(2 * CHUNK_SIZE + 10));
        const c0 = ct.slice(8, 8 + full),
            c1 = ct.slice(8 + full, 8 + 2 * full),
            c2 = ct.slice(8 + 2 * full);
        const cat = (...ps: Uint8Array[]) => {
            const out = new Uint8Array(ps.reduce((n, p) => n + p.length, 0));
            let o = 0;
            for (const p of ps) {
                out.set(p, o);
                o += p.length;
            }
            return out as Bytes;
        };
        const header = ct.slice(0, 8);
        const flipped = (i: number) => {
            const c = ct.slice();
            c[i] ^= 1;
            return c;
        };
        const bad: Record<string, Bytes> = {
            'header flip': flipped(3),
            'chunk flip': flipped(100),
            'tag flip': flipped(ct.length - 1),
            'last chunk dropped': cat(header, c0, c1),
            'truncated byte': ct.slice(0, -1),
            reordered: cat(header, c1, c0, c2),
            'trailing byte': cat(ct, new Uint8Array(1)),
            'header only': header,
            empty: new Uint8Array(0) as Bytes,
        };
        for (const [name, c] of Object.entries(bad)) {
            await expect(decrypt(ks, c), name).rejects.toThrow();
        }
    });

    it('reports a bad header as malformed', async () => {
        const ks = await derive(newKey(false), '');
        const ct = await encrypt(ks, pattern(10));
        const c = ct.slice();
        c[0] = 2;
        await expect(decrypt(ks, c)).rejects.toMatchObject({ kind: 'malformed' });
        await expect(decrypt(ks, ct.slice(0, 5))).rejects.toMatchObject({ kind: 'malformed' });
    });

    it('fails with the wrong key', async () => {
        const ct = await encrypt(await derive(newKey(false), ''), pattern(10));
        await expect(decrypt(await derive(newKey(false), ''), ct)).rejects.toThrow();
    });
});

// R8.7: files are read through File.stream(), never buffered whole.
describe('encryptFile', () => {
    it('streams the file without arrayBuffer()', async () => {
        const ks = await derive(newKey(false), '');
        const data = pattern(2 * CHUNK_SIZE + 3);
        const file = {
            size: data.length,
            stream: vi.fn(() => source(data)),
            arrayBuffer: vi.fn(() => Promise.reject(new Error('arrayBuffer called'))),
            bytes: vi.fn(() => Promise.reject(new Error('bytes called'))),
            text: vi.fn(() => Promise.reject(new Error('text called'))),
        } as unknown as Blob;
        const ct = await collect(encryptFile(ks, file));
        expect(file.stream).toHaveBeenCalledOnce();
        expect(await decrypt(ks, ct)).toEqual(data);
    });
});

// SPEC file stream: header 8, one 16-byte tag per chunk, at least one chunk.
describe('streamSize', () => {
    it('matches the Go StreamSize values', () => {
        expect(streamSize(0)).toBe(24);
        expect(streamSize(1)).toBe(25);
        expect(streamSize(CHUNK_SIZE)).toBe(8 + CHUNK_SIZE + 16);
        expect(streamSize(CHUNK_SIZE + 1)).toBe(8 + CHUNK_SIZE + 1 + 32);
        expect(streamSize(100 * 2 ** 20)).toBe(8 + 100 * 2 ** 20 + 1600 * 16);
    });
});
