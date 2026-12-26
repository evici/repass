// Secret requests: the requester's key pair, the sealed label, the
// responder's encrypted answer, and opening it from the inbox.
import * as api from './api';
import {
    type Bytes,
    fromB64,
    type Keys,
    generateRequestKeyPair,
    importPrivateKey,
    labelKey,
    openLabel,
    requesterKeys,
    respondProof,
    responderKeys,
    sealLabel,
    sealMeta,
    streamSize,
    toB64,
} from './crypto/envelope';
import type { FileJob } from './crypto/worker';
import { type Expiry, expiryOf } from './lib/expiry';
import {
    buildMeta,
    decryptOpened,
    encodeMeta,
    type Revealed,
    runFileJob,
    verifiers,
} from './secrets';

const utf8 = (s: string) => new TextEncoder().encode(s);

export interface CreatedRequest {
    id: string;
    reqPub: Bytes;
    reqPriv: Bytes;
    manageToken: string;
    expiry: Expiry;
}

/**
 * Creates a request. The label is sealed with a key from reqPub, which the
 * server never sees. notify works as in createSecret.
 */
export async function createRequest(input: {
    label: string;
    expiresIn: number;
    notify?: () => Promise<void>;
}): Promise<CreatedRequest> {
    const { publicKey, privateKey } = await generateRequestKeyPair();
    const label =
        input.label === ''
            ? undefined
            : toB64(await sealLabel(await labelKey(publicKey), utf8(input.label)));
    const proof = toB64(await respondProof(publicKey));
    await input.notify?.(); // last: the account may change during the steps above
    const sentAt = Date.now();
    const res = await api.createRequest({
        expires_in: input.expiresIn,
        respond_proof: proof,
        ...(label !== undefined && { label }),
        ...(input.notify && { notify: true }),
    });
    return {
        id: res.id,
        reqPub: publicKey,
        reqPriv: privateKey,
        manageToken: res.manage_token,
        expiry: expiryOf(res.expires_at, sentAt, input.expiresIn),
    };
}

const origin = () => location.origin;

/** The link for the person asked; its fragment is req_pub. */
export const respondURL = (r: CreatedRequest) =>
    `${origin()}/r/${encodeURIComponent(r.id)}#${toB64(r.reqPub)}`;

/** The requester's private inbox link; its fragment is req_priv and the manage token. */
export const inboxURL = (r: CreatedRequest) =>
    `${origin()}/r/${encodeURIComponent(r.id)}/inbox#${toB64(r.reqPriv)}.${r.manageToken}`;

/** Thrown when a label can't be decrypted: the link's key doesn't fit the request. */
export class BadLinkError extends Error {}

/** Decrypts a sealed label (base64). Throws BadLinkError. */
export async function openRequestLabel(reqPub: Bytes, sealed: string): Promise<string> {
    try {
        return new TextDecoder('utf-8', { fatal: true }).decode(
            await openLabel(await labelKey(reqPub), fromB64(sealed)),
        );
    } catch {
        throw new BadLinkError();
    }
}

/** Thrown when an answer's upload is no longer accepted; the request itself may still be open. */
export class UploadExpiredError extends Error {}

/**
 * Encrypts and sends the answer to a request: text, or a file with text as
 * its note. A file goes up through the file worker, under the request's id.
 * Throws api.ApiError or UploadExpiredError.
 */
export async function respond(input: {
    id: string;
    reqPub: Bytes;
    text: string;
    file?: File;
    onProgress?: (fraction: number) => void;
}): Promise<void> {
    const eph = await importPrivateKey((await generateRequestKeyPair()).privateKey);
    const ks = await responderKeys(eph, input.reqPub);
    const meta = await sealMeta(ks, encodeMeta(buildMeta(input.text, input.file)));
    const fileSize = input.file && streamSize(input.file.size);
    const res = await api.respond(input.id, {
        respond_proof: toB64(await respondProof(input.reqPub)),
        eph_pub: toB64(eph.publicKey),
        meta: toB64(meta),
        ...verifiers(ks),
        ...(fileSize !== undefined && { file_size: fileSize }),
    });
    if (input.file && res.upload_token) {
        // An unfinished upload doesn't use up the request: answering again replaces it.
        const job: FileJob = {
            op: 'upload',
            keys: ks,
            file: input.file,
            id: input.id,
            token: res.upload_token,
        };
        try {
            await runFileJob(job, (done) => input.onProgress?.(done / fileSize!));
        } catch (err) {
            if (err instanceof api.ApiError && err.code === 'not_found')
                throw new UploadExpiredError();
            throw err;
        }
    }
}

/** Thrown when an answer's key is unusable (e.g. a low-order point); the answer is not opened. */
export class BadAnswerError extends Error {}

/** Opens and decrypts a request's answer, consuming it. Throws api.ApiError, BadAnswerError, or UndecryptableError. */
export async function openAnswer(
    id: string,
    reqPriv: Bytes,
    manageToken: string,
    ephPub: string,
): Promise<Revealed> {
    const req = await importPrivateKey(reqPriv);
    let ks: Keys;
    try {
        ks = await requesterKeys(req, fromB64(ephPub));
    } catch {
        throw new BadAnswerError();
    }
    const res = await api.openRequest(id, manageToken, verifiers(ks));
    return decryptOpened(id, ks, res);
}
