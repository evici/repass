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

/** A non-2xx response; code is the server's error code, or "network". */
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
        const data = await res.json().catch(() => ({}));
        throw new ApiError(res.status, typeof data.error === 'string' ? data.error : 'generic');
    }
    return res;
}

async function call<T>(
    method: string,
    path: string,
    body?: unknown,
    headers: Record<string, string> = {},
): Promise<T> {
    const res = await send(method, path, body, headers);
    return (res.status === 204 ? {} : await res.json().catch(() => ({}))) as T;
}

export const getConfig = () => call<Config>('GET', '/api/config');

export const logout = () => call<object>('POST', '/auth/logout');

export const createSecret = (req: CreateSecretRequest) =>
    call<{ id: string; status_token: string; upload_token?: string }>('POST', '/api/secrets', req);

export const openSecret = (id: string, verifiers: { key_verifier: string; verifier: string }) =>
    call<OpenedSecret>('POST', `/api/secrets/${encodeURIComponent(id)}/open`, verifiers);

// The status token travels only in a header, never in a URL.
export const secretStatus = (id: string, statusToken: string) =>
    call<SecretStatus>('GET', `/api/secrets/${encodeURIComponent(id)}/status`, undefined, {
        'X-Status-Token': statusToken,
    });

export const burnSecret = (id: string, statusToken: string) =>
    call<object>('DELETE', `/api/secrets/${encodeURIComponent(id)}`, undefined, {
        'X-Status-Token': statusToken,
    });

const secretPath = (id: string) => `/api/secrets/${encodeURIComponent(id)}`;

export const uploadPart = (id: string, uploadToken: string, part: number, body: Uint8Array) =>
    call<object>('PUT', `${secretPath(id)}/file/${part}`, body, {
        Authorization: `Upload ${uploadToken}`,
    });

export const completeUpload = (id: string, uploadToken: string) =>
    call<object>('POST', `${secretPath(id)}/file/complete`, undefined, {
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
    if (!res.body) throw new ApiError(res.status, 'generic');
    return res.body;
}

const requestPath = (id: string) => `/api/requests/${encodeURIComponent(id)}`;

export const createRequest = (req: {
    expires_in: number;
    respond_proof: string;
    label?: string;
    notify?: boolean;
}) => call<{ id: string; manage_token: string }>('POST', '/api/requests', req);

export const requestInfo = (id: string) => call<RequestInfo>('GET', requestPath(id));

export const respond = (id: string, req: RespondRequest) =>
    call<{ upload_token?: string }>('POST', `${requestPath(id)}/response`, req);

// The manage token travels only in a header, never in a URL.
export const requestStatus = (id: string, manageToken: string) =>
    call<RequestStatus>('GET', `${requestPath(id)}/status`, undefined, {
        'X-Manage-Token': manageToken,
    });

export const openRequest = (
    id: string,
    manageToken: string,
    verifiers: { key_verifier: string; verifier: string },
) =>
    call<OpenedSecret>('POST', `${requestPath(id)}/open`, verifiers, {
        'X-Manage-Token': manageToken,
    });

export const burnRequest = (id: string, manageToken: string) =>
    call<object>('DELETE', requestPath(id), undefined, { 'X-Manage-Token': manageToken });
