// Client for the repass HTTP API (SPEC "HTTP API v1").

export interface AuthState {
    required: boolean; // creating needs a login or an API token
    login: boolean; // OIDC login is configured
    user: string | null; // the logged-in email
    notify: boolean; // the caller can ask to be emailed (logged in, and email is set up)
}

export interface Config {
    max_text_bytes: number;
    max_file_bytes: number;
    expiry_presets: number[];
    allow_custom_expiry: boolean;
    min_expiry: number;
    max_expiry: number;
    auth: AuthState;
}

export interface CreateSecretRequest {
    expires_in: number;
    one_time: boolean;
    meta: string;
    verifier: string;
    key_verifier: string;
    file_size?: number; // ciphertext stream bytes, for a file secret
    notify?: boolean; // email the logged-in creator on the first open
}

export interface OpenedSecret {
    meta: string;
    one_time: boolean;
    file_size?: number;
    download_token?: string;
}

export type RequestState = 'open' | 'answered' | 'opened' | 'burned' | 'expired';

/** The responder's view of a request. */
export interface RequestInfo {
    label?: string;
    expires_at: string; // RFC 3339
    state: RequestState;
}

/** The requester's view; eph_pub is set once answered. */
export interface RequestStatus {
    state: RequestState;
    label?: string;
    created_at: string; // RFC 3339
    expires_at: string;
    answered_at: string | null;
    opened_at: string | null;
    has_file: boolean;
    eph_pub?: string;
}

export interface RespondRequest {
    respond_proof: string;
    eph_pub: string;
    meta: string;
    verifier: string;
    key_verifier: string;
    file_size?: number;
}

export interface SecretStatus {
    state: 'pending' | 'available' | 'opened' | 'burned' | 'expired';
    created_at: string; // RFC 3339
    expires_at: string;
    opened_at: string | null;
    open_count: number;
    one_time: boolean;
    has_file: boolean;
    failed_attempts: number;
    burn_reason?: 'creator' | 'attempts';
}

/**
 * A failed call. code is the server's error code, or one set here: "network"
 * (no complete response, status 0), "invalid_response" (a 2xx that isn't what
 * the API promises), "rate_limited" for any 429, else "generic".
 */
export class ApiError extends Error {
    readonly status: number;
    readonly code: string;
    constructor(status: number, code: string) {
        super(`api: ${status} ${code}`);
        this.status = status;
        this.code = code;
    }
}

/** Sends a request; a Uint8Array body goes as raw bytes, anything else as JSON. */
async function send(
    method: string,
    path: string,
    body?: unknown,
    headers: Record<string, string> = {},
): Promise<Response> {
    const raw = body instanceof Uint8Array;
    let res: Response;
    try {
        res = await fetch(path, {
            method,
            headers:
                body === undefined
                    ? headers
                    : {
                          ...headers,
                          'Content-Type': raw ? 'application/octet-stream' : 'application/json',
                      },
            body:
                body === undefined
                    ? undefined
                    : raw
                      ? (body as Uint8Array<ArrayBuffer>)
                      : JSON.stringify(body),
        });
    } catch {
        throw new ApiError(0, 'network');
    }
    if (!res.ok) {
        if (res.status === 429) throw new ApiError(429, 'rate_limited');
        const data = await res.json().catch(() => null); // e.g. a proxy's error page
        throw new ApiError(res.status, typeof data?.error === 'string' ? data.error : 'generic');
    }
    return res;
}

type Guard<T> = (v: unknown) => v is T;

/** Sends a request and checks its JSON answer. */
async function call<T>(
    valid: Guard<T>,
    method: string,
    path: string,
    body?: unknown,
    headers: Record<string, string> = {},
): Promise<T> {
    const res = await send(method, path, body, headers);
    // Read and parsed apart: only a failed read means the connection broke mid-body.
    const text = await res.text().catch(() => {
        throw new ApiError(0, 'network');
    });
    const data = parseJSON(text);
    if (!valid(data) || isErrorBody(data)) throw new ApiError(res.status, 'invalid_response');
    return data;
}

function parseJSON(text: string): unknown {
    try {
        return JSON.parse(text);
    } catch {
        return undefined;
    }
}

/** The server's error body, {"error": code}; no success answer has that field. */
const isErrorBody = (v: unknown) => (v as { error?: unknown }).error !== undefined;

/** Sends a request that the server answers with 204. */
async function callVoid(
    method: string,
    path: string,
    body?: unknown,
    headers: Record<string, string> = {},
): Promise<void> {
    const res = await send(method, path, body, headers);
    if (res.status !== 204) throw new ApiError(res.status, 'invalid_response');
}

const isBoolean = (v: unknown): v is boolean => typeof v === 'boolean';
const isCount = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0;
const isText = (v: unknown): v is string => typeof v === 'string' && v !== '';
const isTime = (v: unknown): v is string => isText(v) && !Number.isNaN(Date.parse(v));
const oneOf =
    <T extends string>(...values: T[]): Guard<T> =>
    (v): v is T =>
        values.includes(v as T);
const optional =
    <T>(valid: Guard<T>): Guard<T | undefined> =>
    (v): v is T | undefined =>
        v === undefined || valid(v);
const nullable =
    <T>(valid: Guard<T>): Guard<T | null> =>
    (v): v is T | null =>
        v === null || valid(v);
const listOf =
    <T>(valid: Guard<T>): Guard<T[]> =>
    (v): v is T[] =>
        Array.isArray(v) && v.every(valid);

/** An object with these fields; others are allowed, so the server can add some. */
const object =
    <T>(fields: { [K in keyof T]-?: Guard<T[K]> }): Guard<T> =>
    (v): v is T =>
        typeof v === 'object' &&
        v !== null &&
        !Array.isArray(v) &&
        (Object.keys(fields) as (keyof T)[]).every((k) => fields[k]((v as T)[k]));

const isConfig = object<Config>({
    max_text_bytes: isCount,
    max_file_bytes: isCount,
    expiry_presets: listOf(isCount),
    allow_custom_expiry: isBoolean,
    min_expiry: isCount,
    max_expiry: isCount,
    auth: object<AuthState>({
        required: isBoolean,
        login: isBoolean,
        user: nullable(isText),
        notify: isBoolean,
    }),
});

const isOpenedObject = object<OpenedSecret>({
    meta: isText,
    one_time: isBoolean,
    file_size: optional(isCount),
    download_token: optional(isText),
});
// A file without its token could never be downloaded.
const isOpened = (v: unknown): v is OpenedSecret =>
    isOpenedObject(v) && (v.file_size === undefined || v.download_token !== undefined);

const isSecretStatus = object<SecretStatus>({
    state: oneOf('pending', 'available', 'opened', 'burned', 'expired'),
    created_at: isTime,
    expires_at: isTime,
    opened_at: nullable(isTime),
    open_count: isCount,
    one_time: isBoolean,
    has_file: isBoolean,
    failed_attempts: isCount,
    burn_reason: optional(oneOf('creator', 'attempts')),
});

const isRequestState = oneOf<RequestState>('open', 'answered', 'opened', 'burned', 'expired');

const isRequestInfo = object<RequestInfo>({
    label: optional(isText),
    expires_at: isTime,
    state: isRequestState,
});

const isRequestStatusObject = object<RequestStatus>({
    state: isRequestState,
    label: optional(isText),
    created_at: isTime,
    expires_at: isTime,
    answered_at: nullable(isTime),
    opened_at: nullable(isTime),
    has_file: isBoolean,
    eph_pub: optional(isText),
});
// An answer without its key could never be decrypted.
const isRequestStatus = (v: unknown): v is RequestStatus =>
    isRequestStatusObject(v) &&
    (v.eph_pub !== undefined || (v.state !== 'answered' && v.state !== 'opened'));

/** An upload token must come back when the request announced a file. */
const uploadTokenFor = (fileSize?: number): Guard<string | undefined> =>
    fileSize === undefined ? optional(isText) : isText;

export const getConfig = () => call(isConfig, 'GET', '/api/config');

export const logout = () => callVoid('POST', '/auth/logout');

export const createSecret = (req: CreateSecretRequest) =>
    call(
        object<{ id: string; status_token: string; upload_token?: string; expires_at?: string }>({
            id: isText,
            status_token: isText,
            upload_token: uploadTokenFor(req.file_size),
            expires_at: optional(isTime), // older servers don't send it
        }),
        'POST',
        '/api/secrets',
        req,
    );

export const openSecret = (id: string, verifiers: { key_verifier: string; verifier: string }) =>
    call(isOpened, 'POST', `/api/secrets/${encodeURIComponent(id)}/open`, verifiers);

// The status token travels only in a header, never in a URL.
export const secretStatus = (id: string, statusToken: string) =>
    call(isSecretStatus, 'GET', `/api/secrets/${encodeURIComponent(id)}/status`, undefined, {
        'X-Status-Token': statusToken,
    });

export const burnSecret = (id: string, statusToken: string) =>
    callVoid('DELETE', `/api/secrets/${encodeURIComponent(id)}`, undefined, {
        'X-Status-Token': statusToken,
    });

const secretPath = (id: string) => `/api/secrets/${encodeURIComponent(id)}`;

export const uploadPart = (id: string, uploadToken: string, part: number, body: Uint8Array) =>
    callVoid('PUT', `${secretPath(id)}/file/${part}`, body, {
        Authorization: `Upload ${uploadToken}`,
    });

export const completeUpload = (id: string, uploadToken: string) =>
    callVoid('POST', `${secretPath(id)}/file/complete`, undefined, {
        Authorization: `Upload ${uploadToken}`,
    });

/** The encrypted file as a byte stream. */
export async function fileStream(
    id: string,
    downloadToken: string,
): Promise<ReadableStream<Uint8Array<ArrayBuffer>>> {
    const res = await send('GET', `${secretPath(id)}/file`, undefined, {
        Authorization: `Download ${downloadToken}`,
    });
    if (!res.body) throw new ApiError(res.status, 'invalid_response');
    return res.body;
}

const requestPath = (id: string) => `/api/requests/${encodeURIComponent(id)}`;

export const createRequest = (req: {
    expires_in: number;
    respond_proof: string;
    label?: string;
    notify?: boolean;
}) =>
    call(
        object<{ id: string; manage_token: string; expires_at?: string }>({
            id: isText,
            manage_token: isText,
            expires_at: optional(isTime), // older servers don't send it
        }),
        'POST',
        '/api/requests',
        req,
    );

export const requestInfo = (id: string) => call(isRequestInfo, 'GET', requestPath(id));

export const respond = (id: string, req: RespondRequest) =>
    call(
        object<{ upload_token?: string }>({ upload_token: uploadTokenFor(req.file_size) }),
        'POST',
        `${requestPath(id)}/response`,
        req,
    );

// The manage token travels only in a header, never in a URL.
export const requestStatus = (id: string, manageToken: string) =>
    call(isRequestStatus, 'GET', `${requestPath(id)}/status`, undefined, {
        'X-Manage-Token': manageToken,
    });

export const openRequest = (
    id: string,
    manageToken: string,
    verifiers: { key_verifier: string; verifier: string },
) =>
    call(isOpened, 'POST', `${requestPath(id)}/open`, verifiers, {
        'X-Manage-Token': manageToken,
    });

export const burnRequest = (id: string, manageToken: string) =>
    callVoid('DELETE', requestPath(id), undefined, { 'X-Manage-Token': manageToken });
