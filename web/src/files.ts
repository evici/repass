// File upload and download with streaming encryption. These run inside the
// file worker (crypto/worker.ts), so a large file never sits in the page's memory.
import * as api from './api';
import {
    type Bytes,
    CHUNK_SIZE,
    decryptStream,
    encryptStream,
    type Keys,
    streamSize,
} from './crypto/envelope';

/** Largest part the server accepts: 64 sealed chunks plus the stream header. */
export const MAX_PART = 64 * (CHUNK_SIZE + 16) + 8;

const RETRIES = 3; // per part, after the first attempt
const RETRY_DELAY_MS = 1000; // doubled after each retry

export type Progress = (done: number, total: number) => void;

/** Passes progress on only when the whole percentage of total changes; reaching total always does. */
export function wholePercents(total: number, onProgress: (done: number) => void) {
    let last = -1;
    return (done: number) => {
        const percent = total > 0 ? Math.floor((done / total) * 100) : 100;
        if (percent === last) return;
        last = percent;
        onProgress(done);
    };
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Calls send, retrying network errors and 5xx. landed(err) tells whether a retry's error means an earlier attempt succeeded. */
async function withRetry(
    send: () => Promise<unknown>,
    landed: (err: unknown) => boolean = () => false,
) {
    for (let attempt = 0; ; attempt++) {
        try {
            return await send();
        } catch (err) {
            if (attempt > 0 && landed(err)) return;
            const transient =
                err instanceof api.ApiError && (err.status === 0 || err.status >= 500);
            if (!transient || attempt >= RETRIES) throw err;
            await sleep(RETRY_DELAY_MS * 2 ** attempt);
        }
    }
}

// Parts go strictly in order, so a 409 on a retry means an earlier attempt
// was stored and only its response was lost.
const putPart = (id: string, token: string, part: number, body: Uint8Array) =>
    withRetry(
        () => api.uploadPart(id, token, part, body),
        (err) => err instanceof api.ApiError && err.code === 'out_of_order',
    );

const READ_SIZE = 256 * 1024; // plaintext read from the file at once

/** The file's bytes, read as needed. Blob.stream() would let the browser choose how much to read at once. */
function readFile(file: Blob): ReadableStream<Bytes> {
    let offset = 0;
    return new ReadableStream({
        async pull(controller) {
            if (offset >= file.size) return controller.close();
            const slice = file.slice(offset, offset + READ_SIZE);
            offset += slice.size;
            controller.enqueue(new Uint8Array(await slice.arrayBuffer()));
        },
    });
}

/** Encrypts file and uploads it as the pending file of secret id, then completes the upload. */
export async function uploadFile(
    ks: Keys,
    file: Blob,
    id: string,
    token: string,
    onProgress: Progress,
) {
    const total = streamSize(file.size);
    const reader = readFile(file).pipeThrough(encryptStream(ks)).getReader();
    const buf = new Uint8Array(MAX_PART);
    let len = 0;
    let part = 0;
    let sent = 0;
    const flush = async () => {
        await putPart(id, token, part++, buf.subarray(0, len));
        sent += len;
        len = 0;
        onProgress(sent, total);
    };
    for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (len + value.length > MAX_PART) await flush(); // pieces are a header or one sealed chunk
        buf.set(value, len);
        len += value.length;
    }
    await flush(); // the stream always ends with a final chunk, so this part is never empty
    await withRetry(() => api.completeUpload(id, token)); // repeating a landed complete succeeds
}

const BLOB_BATCH = 4 * 1024 * 1024; // move decrypted bytes into the Blob this often

/**
 * Downloads and decrypts a file. The Blob is returned only after the whole
 * stream has been authenticated; any failure rejects with no output (R8.6).
 */
export async function downloadFile(
    ks: Keys,
    id: string,
    token: string,
    onProgress: (done: number) => void,
): Promise<Blob> {
    const reader = (await api.fileStream(id, token)).pipeThrough(decryptStream(ks)).getReader();
    const type = 'application/octet-stream'; // never let a browser render the content
    let blob = new Blob([], { type });
    let batch: Bytes[] = [];
    let batched = 0;
    let done = 0;
    for (;;) {
        let r: ReadableStreamReadResult<Bytes>;
        try {
            r = await reader.read();
        } catch (err) {
            if (err instanceof TypeError) throw new api.ApiError(0, 'network'); // the connection broke
            throw err;
        }
        if (r.done) break;
        batch.push(r.value);
        batched += r.value.length;
        done += r.value.length;
        if (batched >= BLOB_BATCH) {
            blob = new Blob([blob, ...batch], { type });
            batch = [];
            batched = 0;
        }
        onProgress(done);
    }
    return new Blob([blob, ...batch], { type });
}
