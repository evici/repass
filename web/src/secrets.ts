// Creating and revealing secrets: client-side encryption plus the API calls.
import * as api from './api';
import { argon2InWorker } from './crypto/argon2';
import {
    derive,
    EnvelopeError,
    fromB64,
    type Key,
    type Keys,
    keyToString,
    newKey,
    openMeta,
    paddedLength,
    sealMeta,
    streamSize,
    toB64,
} from './crypto/envelope';
import type { FileJob, FileMessage } from './crypto/worker';
import { type Expiry, expiryOf } from './lib/expiry';

type FileMeta = { k: 'file'; name: string; type: string; size: number; note?: string };
type Meta = { k: 'text'; text: string } | FileMeta;

/** A text secret, or a file with text as its optional note. */
export function buildMeta(text: string, file?: File): Meta {
    if (!file) return { k: 'text', text };
    return {
        k: 'file',
        name: file.name,
        type: file.type,
        size: file.size,
        ...(text !== '' && { note: text }),
    };
}

export const encodeMeta = (m: Meta) => new TextEncoder().encode(JSON.stringify(m));

/** Whether the text (and file name) fit the server's limit once wrapped, encoded, and padded. */
export function metaFits(text: string, file: File | undefined, maxTextBytes: number): boolean {
    return paddedLength(encodeMeta(buildMeta(text, file)).length) <= maxTextBytes;
}

/** Runs one job in a fresh file worker, terminated afterwards so its memory is freed. */
export function runFileJob(
    job: FileJob,
    onProgress: (done: number) => void,
): Promise<Blob | undefined> {
    return new Promise((resolve, reject) => {
        const w = new Worker(new URL('./crypto/worker.ts', import.meta.url), { type: 'module' });
        w.onmessage = (e: MessageEvent<FileMessage>) => {
            const m = e.data;
            if (m.type === 'progress') return onProgress(m.done);
            w.terminate();
            if (m.type === 'done') return resolve(m.blob);
            const err = m.error;
            if ('api' in err) reject(new api.ApiError(err.api.status, err.api.code));
            else if ('envelope' in err) reject(new EnvelopeError(err.envelope));
            else reject(new Error(err.other));
        };
        w.onerror = (e) => {
            w.terminate();
            reject(new Error(e.message));
        };
        w.onmessageerror = () => {
            w.terminate();
            reject(new Error('file worker: unreadable message'));
        };
        w.postMessage(job);
    });
}

export interface CreatedSecret {
    id: string;
    key: string; // key string for the URL fragment
    statusToken: string;
    expiry: Expiry;
}

/**
 * Encrypts and stores a secret: the text, or the file with the text as its note.
 * A file is uploaded by the file worker; onProgress gets the fraction sent.
 * notify asks for an email; it is awaited right before the secret is sent, and
 * nothing is sent if it throws.
 */
export async function createSecret(input: {
    text: string;
    file?: File;
    password: string;
    expiresIn: number;
    oneTime: boolean;
    notify?: () => Promise<void>;
    onProgress?: (fraction: number) => void;
}): Promise<CreatedSecret> {
    const key = newKey(input.password !== '');
    const ks = await derive(key, input.password, argon2InWorker);
    const meta = await sealMeta(ks, encodeMeta(buildMeta(input.text, input.file)));
    const fileSize = input.file && streamSize(input.file.size);
    await input.notify?.(); // last: the account may change during the steps above
    const sentAt = Date.now();
    const res = await api.createSecret({
        expires_in: input.expiresIn,
        one_time: input.oneTime,
        meta: toB64(meta),
        verifier: toB64(ks.verifier),
        key_verifier: toB64(ks.keyVerifier),
        ...(fileSize !== undefined && { file_size: fileSize }),
        ...(input.notify && { notify: true }),
    });
    if (input.file && res.upload_token) {
        const job: FileJob = {
            op: 'upload',
            keys: ks,
            file: input.file,
            id: res.id,
            token: res.upload_token,
        };
        try {
            await runFileJob(job, (done) => input.onProgress?.(done / fileSize!));
        } catch (err) {
            api.burnSecret(res.id, res.status_token).catch(() => {}); // drop the half-uploaded secret now, not at the sweep
            throw err;
        }
    }
    return {
        id: res.id,
        key: keyToString(key),
        statusToken: res.status_token,
        expiry: expiryOf(res.expires_at, sentAt, input.expiresIn),
    };
}

export interface RevealedFile {
    kind: 'file';
    id: string;
    name: string;
    type: string;
    size: number;
    note?: string;
    oneTime: boolean;
    downloadToken: string;
    keys: Keys;
}

export type Revealed = { kind: 'text'; text: string; oneTime: boolean } | RevealedFile;

const isFileMeta = (m: Meta): m is FileMeta =>
    m.k === 'file' &&
    typeof m.name === 'string' &&
    typeof m.type === 'string' &&
    Number.isSafeInteger(m.size) &&
    m.size >= 0 &&
    (m.note === undefined || typeof m.note === 'string');

/** The server released the secret (consuming it if one-time) but it couldn't be decrypted or parsed. */
export class UndecryptableError extends Error {}

/** Opens and decrypts a secret. Throws api.ApiError (e.g. wrong_password, not_found). */
export async function revealSecret(id: string, key: Key, password: string): Promise<Revealed> {
    const ks = await derive(key, password, argon2InWorker);
    const res = await api.openSecret(id, verifiers(ks));
    return decryptOpened(id, ks, res);
}

export const verifiers = (ks: Keys) => ({
    key_verifier: toB64(ks.keyVerifier),
    verifier: toB64(ks.verifier),
});

/** Decrypts what an open returned. Throws UndecryptableError. */
export async function decryptOpened(
    id: string,
    ks: Keys,
    res: api.OpenedSecret,
): Promise<Revealed> {
    let meta: Meta;
    try {
        meta = JSON.parse(new TextDecoder().decode(await openMeta(ks, fromB64(res.meta))));
    } catch {
        throw new UndecryptableError();
    }
    if (typeof meta !== 'object' || meta === null) throw new UndecryptableError();
    if (meta.k === 'text' && typeof meta.text === 'string')
        return { kind: 'text', text: meta.text, oneTime: res.one_time };
    if (isFileMeta(meta) && res.download_token) {
        const { name, type, size, note } = meta;
        return {
            kind: 'file',
            id,
            name,
            type,
            size,
            note,
            oneTime: res.one_time,
            downloadToken: res.download_token,
            keys: ks,
        };
    }
    throw new UndecryptableError();
}

/**
 * Downloads and decrypts a revealed file in the file worker. onProgress gets
 * the fraction done. Throws api.ApiError or EnvelopeError (tampered or truncated).
 */
export async function downloadSecretFile(
    f: RevealedFile,
    onProgress: (fraction: number) => void,
): Promise<Blob> {
    const job: FileJob = {
        op: 'download',
        keys: f.keys,
        size: f.size,
        id: f.id,
        token: f.downloadToken,
    };
    return (await runFileJob(job, (done) => onProgress(f.size > 0 ? done / f.size : 1)))!;
}

/** The creator's private status link; the token stays in the fragment. */
export const statusURL = (secret: CreatedSecret) =>
    `${location.origin}/status/${encodeURIComponent(secret.id)}#${secret.statusToken}`;

export const secretURL = (id: string, key?: string) =>
    `${location.origin}/s/${encodeURIComponent(id)}${key ? `#${key}` : ''}`;
