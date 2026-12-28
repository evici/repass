import { afterEach, expect, it, vi } from 'vitest';
import { CHUNK_SIZE, derive, encryptFile, newKey } from './envelope';
import type { FileJob, FileMessage } from './worker';

afterEach(() => vi.unstubAllGlobals());

it('posts download progress once per whole percent, up to completion', async () => {
    const chunks = 250;
    const size = chunks * CHUNK_SIZE;
    const keys = await derive(newKey(false), '');
    const sealed = await new Response(encryptFile(keys, new Blob([new Uint8Array(size)]))).blob();
    vi.stubGlobal(
        'fetch',
        vi.fn(async () => new Response(sealed)),
    );
    const posted: FileMessage[] = [];
    const worker: {
        postMessage: (m: FileMessage) => void;
        onmessage?: (e: { data: FileJob }) => Promise<void>;
    } = { postMessage: (m) => posted.push(m) };
    vi.stubGlobal('self', worker);
    await import('./worker');

    await worker.onmessage!({ data: { op: 'download', keys, id: 'id', token: 't', size } });

    const progress = posted.filter((m) => m.type === 'progress').map((m) => m.done);
    const percents = progress.map((done) => Math.floor((done / size) * 100));
    expect(new Set(percents).size).toBe(percents.length);
    expect(percents.length).toBeGreaterThan(50); // still moves smoothly
    expect(progress.at(-1)).toBe(size);
    expect(posted.at(-1)).toMatchObject({ type: 'done' });
});
