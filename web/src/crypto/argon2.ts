import type { Argon2, Bytes } from './envelope';

/** Argon2 in a fresh worker that is terminated afterwards, so its memory is freed. */
export const argon2InWorker: Argon2 = (password, salt) =>
    new Promise<Bytes>((resolve, reject) => {
        const w = new Worker(new URL('./argon2.worker.ts', import.meta.url), { type: 'module' });
        w.onmessage = (
            e: MessageEvent<{ ok: true; out: Bytes } | { ok: false; error: string }>,
        ) => {
            w.terminate();
            if (e.data.ok) resolve(e.data.out);
            else reject(new Error(e.data.error));
        };
        w.onerror = (e) => {
            w.terminate();
            reject(new Error(e.message));
        };
        w.postMessage({ password, salt });
    });
