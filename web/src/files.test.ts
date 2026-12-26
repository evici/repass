import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import transfer from '../../testdata/vectors/transfer.json';
import { ApiError } from './api';
import {
    type Bytes,
    CHUNK_SIZE,
    decryptStream,
    derive,
    EnvelopeError,
    newKey,
    streamSize,
} from './crypto/envelope';
import { downloadFile, MAX_PART, uploadFile } from './files';

declare const setImmediate: (cb: () => void) => void; // Node; not faked below

const READ = 256 * 1024; // the most plaintext read from a file at once

const pattern = (n: number) => Uint8Array.from({ length: n }, (_, i) => i % 251) as Bytes;

function concat(parts: Uint8Array[]): Bytes {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let o = 0;
    for (const p of parts) {
        out.set(p, o);
        o += p.length;
    }
    return out;
}

async function decrypt(ks: Awaited<ReturnType<typeof derive>>, ct: Bytes): Promise<Bytes> {
    const parts: Uint8Array[] = [];
    for await (const p of new Blob([ct]).stream().pipeThrough(decryptStream(ks))) parts.push(p);
    return concat(parts);
}

type Reply = 'network' | 'lost' | number; // 'lost': stored, but the response never arrives

/** A fake upload server: records parts, and fails attempts as scripted per part number. */
function fakeUploadServer(script: Partial<Record<number | 'complete', Reply[]>> = {}) {
    const parts: Bytes[] = [];
    const attempts: Partial<Record<number | 'complete', number>> = {};
    const calls: { url: string; auth: string | null }[] = [];
    const fetch = vi.fn(async (url: string, init: RequestInit) => {
        const auth = new Headers(init.headers).get('Authorization');
        calls.push({ url, auth });
        const m = url.match(/^\/api\/secrets\/sid\/file\/(\d+)$/);
        if (init.method === 'POST' && url === '/api/secrets/sid/file/complete') {
            attempts.complete = (attempts.complete ?? 0) + 1;
            const reply = script.complete?.shift();
            if (reply === 'network') throw new TypeError('fetch failed');
            if (typeof reply === 'number')
                return Response.json({ error: 'internal' }, { status: reply });
            if (reply === 'lost') throw new TypeError('fetch failed'); // completing again is idempotent on the server
            return new Response(null, { status: 204 });
        }
        if (init.method !== 'PUT' || !m)
            return Response.json({ error: 'not_found' }, { status: 404 });
        const n = Number(m[1]);
        attempts[n] = (attempts[n] ?? 0) + 1;
        const reply = script[n]?.shift();
        if (reply === 'network') throw new TypeError('fetch failed');
        if (typeof reply === 'number')
            return Response.json(
                { error: reply === 404 ? 'not_found' : 'internal' },
                { status: reply },
            );
        if (n !== parts.length) return Response.json({ error: 'out_of_order' }, { status: 409 });
        parts.push(new Uint8Array(init.body as Uint8Array));
        if (reply === 'lost') throw new TypeError('fetch failed');
        return new Response(null, { status: 204 });
    });
    return { fetch, parts, attempts, calls };
}

/** Resolves p while advancing the faked retry timers. */
async function settle<T>(p: Promise<T>): Promise<T> {
    let done = false;
    p.then(
        () => (done = true),
        () => (done = true),
    );
    while (!done) {
        await vi.advanceTimersByTimeAsync(1000);
        await new Promise<void>((r) => setImmediate(() => r()));
    }
    return p;
}

beforeEach(() => {
    vi.useFakeTimers({ toFake: ['setTimeout'] });
});

afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
});

describe('uploadFile', () => {
    it('sends the file stream in sequential parts of at most 64 chunks, then completes', async () => {
        const ks = await derive(newKey(false), '');
        const data = pattern(128 * CHUNK_SIZE + 5); // 129 chunks: three parts
        const srv = fakeUploadServer();
        vi.stubGlobal('fetch', srv.fetch);
        const progress: number[] = [];
        await uploadFile(ks, new Blob([data]), 'sid', 'utok', (done, total) => {
            expect(total).toBe(streamSize(data.length));
            progress.push(done);
        });

        expect(srv.parts.length).toBe(3);
        for (const p of srv.parts) expect(p.length).toBeLessThanOrEqual(MAX_PART);
        const ct = concat(srv.parts);
        expect(ct.length).toBe(streamSize(data.length));
        expect(await decrypt(ks, ct)).toEqual(data);
        expect(progress.at(-1)).toBe(ct.length);
        expect(srv.calls.map((c) => c.url)).toEqual([
            '/api/secrets/sid/file/0',
            '/api/secrets/sid/file/1',
            '/api/secrets/sid/file/2',
            '/api/secrets/sid/file/complete',
        ]);
        for (const c of srv.calls) expect(c.auth).toBe('Upload utok');
    });

    it('uploads an empty file as one part', async () => {
        const ks = await derive(newKey(false), '');
        const srv = fakeUploadServer();
        vi.stubGlobal('fetch', srv.fetch);
        await uploadFile(ks, new Blob([]), 'sid', 'utok', () => {});
        expect(srv.parts.length).toBe(1);
        expect(await decrypt(ks, srv.parts[0])).toEqual(new Uint8Array(0));
    });

    it('retries a failed part up to 3 times', async () => {
        const ks = await derive(newKey(false), '');
        const data = pattern(70 * CHUNK_SIZE);
        const srv = fakeUploadServer({ 1: [500, 'network', 503] });
        vi.stubGlobal('fetch', srv.fetch);
        await settle(uploadFile(ks, new Blob([data]), 'sid', 'utok', () => {}));
        expect(srv.attempts[1]).toBe(4);
        expect(await decrypt(ks, concat(srv.parts))).toEqual(data);
    });

    it('gives up after the third retry', async () => {
        const ks = await derive(newKey(false), '');
        const srv = fakeUploadServer({ 0: [500, 500, 500, 500] });
        vi.stubGlobal('fetch', srv.fetch);
        await expect(
            settle(uploadFile(ks, new Blob([pattern(10)]), 'sid', 'utok', () => {})),
        ).rejects.toMatchObject({
            status: 500,
        });
        expect(srv.attempts[0]).toBe(4);
        expect(srv.calls.some((c) => c.url.endsWith('/complete'))).toBe(false);
    });

    it('does not retry a client error', async () => {
        const ks = await derive(newKey(false), '');
        const srv = fakeUploadServer({ 0: [404] });
        vi.stubGlobal('fetch', srv.fetch);
        await expect(
            uploadFile(ks, new Blob([pattern(10)]), 'sid', 'utok', () => {}),
        ).rejects.toMatchObject({
            code: 'not_found',
        });
        expect(srv.attempts[0]).toBe(1);
    });

    it('retries completing the upload', async () => {
        const ks = await derive(newKey(false), '');
        const srv = fakeUploadServer({ complete: ['lost', 503] });
        vi.stubGlobal('fetch', srv.fetch);
        await settle(uploadFile(ks, new Blob([pattern(10)]), 'sid', 'utok', () => {}));
        expect(srv.attempts.complete).toBe(3);
    });

    it('treats 409 on a retry as the earlier attempt having landed', async () => {
        const ks = await derive(newKey(false), '');
        const data = pattern(70 * CHUNK_SIZE);
        const srv = fakeUploadServer({ 0: ['lost'] });
        vi.stubGlobal('fetch', srv.fetch);
        await settle(uploadFile(ks, new Blob([data]), 'sid', 'utok', () => {}));
        expect(srv.attempts[0]).toBe(2);
        expect(await decrypt(ks, concat(srv.parts))).toEqual(data);
    });

    it.each([0, 1, CHUNK_SIZE, READ - 1, READ, READ + 1, 2 * READ])(
        'reads a file of %i bytes in slices of at most 256 KiB',
        async (size) => {
            const ks = await derive(newKey(false), '');
            const data = pattern(size);
            const file = new Blob([data]);
            const slice = vi.spyOn(file, 'slice');
            const srv = fakeUploadServer();
            vi.stubGlobal('fetch', srv.fetch);
            await uploadFile(ks, file, 'sid', 'utok', () => {});
            const sizes = slice.mock.results.map((r) => (r.value as Blob).size);
            expect(sizes.length).toBe(Math.ceil(size / READ));
            for (const n of sizes) expect(n).toBeLessThanOrEqual(READ);
            const ct = concat(srv.parts);
            expect(ct.length).toBe(streamSize(size));
            expect(await decrypt(ks, ct)).toEqual(data);
        },
    );

    it('stops reading the file while a part is being sent', async () => {
        const ks = await derive(newKey(false), '');
        const data = pattern(3 * 64 * CHUNK_SIZE);
        const file = new Blob([data]);
        const slice = vi.spyOn(file, 'slice');
        const srv = fakeUploadServer();
        let release = () => {};
        const released = new Promise<void>((r) => (release = r));
        const sending = new Promise<void>((started) => {
            vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
                started();
                await released;
                return srv.fetch(url, init);
            });
        });
        const upload = uploadFile(ks, file, 'sid', 'utok', () => {});
        await sending;
        for (let i = 0; i < 100; i++) await new Promise<void>((r) => setImmediate(() => r()));
        // One part, the slice that completed it, and what the streams queue.
        expect(slice.mock.calls.length).toBeGreaterThan(0);
        expect(slice.mock.calls.length * READ).toBeLessThanOrEqual(64 * CHUNK_SIZE + 4 * READ);
        release();
        await upload;
        expect(await decrypt(ks, concat(srv.parts))).toEqual(data);
    });
});

// The CLI and the server run the same cases.
describe('the shared upload contract', () => {
    it('fills a part up to the limit', async () => {
        const ks = await derive(newKey(false), '');
        const srv = fakeUploadServer();
        vi.stubGlobal('fetch', srv.fetch);
        await uploadFile(ks, new Blob([pattern(65 * CHUNK_SIZE)]), 'sid', 'utok', () => {});
        expect(srv.parts.length).toBe(2);
        expect(srv.parts[0].length).toBe(transfer.max_part_bytes);
    });

    it.each(transfer.uploads)('$name', async ({ replies, ok }) => {
        const errors: Record<string, number> = transfer.errors;
        const complete = 'POST /api/secrets/sid/file/complete';
        const requests: string[] = [];
        const parts: Bytes[] = [];
        vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
            const request = `${init.method} ${url}`;
            requests.push(request);
            if (request === complete) return new Response(null, { status: 204 });
            const reply = replies[parts.length] ?? 'not_found';
            parts.push(new Uint8Array(init.body as Uint8Array)); // a copy: the buffer is reused
            if (reply === 'network') throw new TypeError('fetch failed');
            if (reply === 'stored') return new Response(null, { status: 204 });
            return Response.json({ error: reply }, { status: errors[reply] });
        });
        const ks = await derive(newKey(false), '');
        const upload = settle(uploadFile(ks, new Blob([pattern(10)]), 'sid', 'utok', () => {}));
        const last = replies[replies.length - 1];
        if (ok) await upload;
        else await expect(upload).rejects.toMatchObject({ status: errors[last], code: last });
        const puts = replies.map(() => 'PUT /api/secrets/sid/file/0');
        expect(requests).toEqual(ok ? [...puts, complete] : puts);
        for (const part of parts) expect(part).toEqual(parts[0]);
        expect(await decrypt(ks, parts[0])).toEqual(pattern(10));
    });
});

/** Serves ct as the download for secret sid with token dtok. */
function fakeDownloadServer(ct: Bytes | number) {
    const fetch = vi.fn(async (url: string, init: RequestInit) => {
        const auth = new Headers(init.headers).get('Authorization');
        if (typeof ct === 'number') return Response.json({ error: 'not_found' }, { status: ct });
        if (url !== '/api/secrets/sid/file' || auth !== 'Download dtok') {
            return Response.json({ error: 'not_found' }, { status: 404 });
        }
        return new Response(new Blob([ct]).stream(), {
            headers: { 'Content-Type': 'application/octet-stream' },
        });
    });
    vi.stubGlobal('fetch', fetch);
}

async function encrypted(n: number) {
    const ks = await derive(newKey(false), '');
    const data = pattern(n);
    const srv = fakeUploadServer();
    vi.stubGlobal('fetch', srv.fetch);
    await uploadFile(ks, new Blob([data]), 'sid', 'utok', () => {});
    vi.unstubAllGlobals();
    return { ks, data, ct: concat(srv.parts) };
}

describe('downloadFile', () => {
    it('decrypts the download into a Blob', async () => {
        const { ks, data, ct } = await encrypted(3 * CHUNK_SIZE + 9);
        fakeDownloadServer(ct);
        const progress: number[] = [];
        const blob = await downloadFile(ks, 'sid', 'dtok', (done) => progress.push(done));
        expect(new Uint8Array(await blob.arrayBuffer())).toEqual(data);
        expect(blob.type).toBe('application/octet-stream');
        expect(progress.at(-1)).toBe(data.length);
    });

    // R8.6: tampered, truncated, or reordered ciphertext fails, with no partial output.
    it('rejects tampered, truncated, and reordered ciphertext', async () => {
        const { ks, ct } = await encrypted(3 * CHUNK_SIZE + 9);
        const full = CHUNK_SIZE + 16;
        const tampered = ct.slice();
        tampered[8 + full + 100] ^= 1;
        const truncated = ct.slice(0, 8 + 3 * full);
        const reordered = concat([
            ct.subarray(0, 8),
            ct.subarray(8 + full, 8 + 2 * full),
            ct.subarray(8, 8 + full),
            ct.subarray(8 + 2 * full),
        ]);
        for (const bad of [tampered, truncated, reordered]) {
            fakeDownloadServer(bad);
            await expect(downloadFile(ks, 'sid', 'dtok', () => {})).rejects.toBeInstanceOf(
                EnvelopeError,
            );
        }
    });

    it('maps a missing download to not_found', async () => {
        const ks = await derive(newKey(false), '');
        fakeDownloadServer(404);
        const err = await downloadFile(ks, 'sid', 'dtok', () => {}).catch((e) => e);
        expect(err).toBeInstanceOf(ApiError);
        expect(err.code).toBe('not_found');
    });
});
