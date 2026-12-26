import { afterEach, describe, expect, it, vi } from 'vitest';
import transfer from '../../testdata/vectors/transfer.json';
import * as api from './api';

afterEach(() => vi.unstubAllGlobals());

const reply = (body: BodyInit | null, status = 200) =>
    vi.stubGlobal(
        'fetch',
        vi.fn(async () => new Response(body, { status })),
    );
const replyJSON = (body: unknown, status = 200) => reply(JSON.stringify(body), status);

const verifiers = { key_verifier: 'kv', verifier: 'v' };
const secretReq = { expires_in: 3600, one_time: true, meta: 'm', ...verifiers };
const answerReq = { respond_proof: 'p', eph_pub: 'e', meta: 'm', ...verifiers };
const time = '2026-12-26T10:00:00Z';

const config = {
    max_text_bytes: 65536,
    max_file_bytes: 104857600,
    expiry_presets: [3600, 86400, 604800],
    allow_custom_expiry: true,
    min_expiry: 60,
    max_expiry: 2592000,
    auth: { required: false, login: true, user: null, notify: false },
};
const secretStatus = {
    state: 'available',
    created_at: time,
    expires_at: time,
    opened_at: null,
    open_count: 0,
    one_time: true,
    has_file: false,
    failed_attempts: 0,
};
const requestStatus = {
    state: 'answered',
    created_at: time,
    expires_at: time,
    answered_at: time,
    opened_at: null,
    has_file: false,
    eph_pub: 'e',
};

const fileSecret = () => api.createSecret({ ...secretReq, file_size: 24 });
const fileAnswer = () => api.respond('id', { ...answerReq, file_size: 24 });

/** Every call that reads a JSON body, with a body the server really sends. */
const calls: [string, () => Promise<unknown>, object][] = [
    ['config', () => api.getConfig(), config],
    ['create text', () => api.createSecret(secretReq), { id: 'i', status_token: 's' }],
    ['create file', fileSecret, { id: 'i', status_token: 's', upload_token: 'u' }],
    [
        'create with its expiry',
        () => api.createSecret(secretReq),
        { id: 'i', status_token: 's', expires_at: time },
    ],
    ['create file, as the server tests pin it', fileSecret, transfer.create.response],
    ['open text', () => api.openSecret('id', verifiers), { meta: 'm', one_time: true }],
    [
        'open file',
        () => api.openSecret('id', verifiers),
        { meta: 'm', one_time: false, file_size: 24, download_token: 'd' },
    ],
    ['secret status', () => api.secretStatus('id', 't'), secretStatus],
    [
        'create request',
        () => api.createRequest({ expires_in: 3600, respond_proof: 'p' }),
        { id: 'i', manage_token: 'm' },
    ],
    ['request info', () => api.requestInfo('id'), { expires_at: time, state: 'open' }],
    ['respond with text', () => api.respond('id', answerReq), {}],
    ['respond with a file', fileAnswer, { upload_token: 'u' }],
    ['request status', () => api.requestStatus('id', 't'), requestStatus],
    [
        'open request',
        () => api.openRequest('id', 't', verifiers),
        { meta: 'm', one_time: true, eph_pub: 'e' },
    ],
];

describe('success responses', () => {
    it.each(calls)('%s: accepts the server shape and fields added later', async (_, call, body) => {
        const later = { ...body, added_later: { x: 1 } };
        replyJSON(later);
        await expect(call()).resolves.toEqual(later);
    });

    it.each(calls)('%s: rejects a body that is not a JSON object', async (_, call) => {
        for (const body of ['', '<html></html>', '{"id":', 'null', '[]', '"ok"']) {
            reply(body);
            await expect(call(), body).rejects.toMatchObject({ code: 'invalid_response' });
        }
        reply(null, 204);
        await expect(call(), '204').rejects.toMatchObject({ code: 'invalid_response' });
    });

    it.each<[string, () => Promise<unknown>, object]>([
        ['config without auth', () => api.getConfig(), { ...config, auth: undefined }],
        ['config with a text limit', () => api.getConfig(), { ...config, max_file_bytes: '1' }],
        ['config with bad presets', () => api.getConfig(), { ...config, expiry_presets: ['1'] }],
        ['an empty id', () => api.createSecret(secretReq), { id: '', status_token: 's' }],
        ['no status token', () => api.createSecret(secretReq), { id: 'i' }],
        ['no upload token for a file', fileSecret, { id: 'i', status_token: 's' }],
        ['no upload token for a file answer', fileAnswer, {}],
        ['no meta', () => api.openSecret('id', verifiers), { one_time: true }],
        [
            'no download token for a file',
            () => api.openSecret('id', verifiers),
            { meta: 'm', one_time: true, file_size: 24 },
        ],
        [
            'no download token for a file answer',
            () => api.openRequest('id', 't', verifiers),
            { meta: 'm', one_time: true, file_size: 24 },
        ],
        [
            'an unknown state',
            () => api.secretStatus('id', 't'),
            { ...secretStatus, state: 'answered' },
        ],
        [
            'an unusable date',
            () => api.requestStatus('id', 't'),
            { ...requestStatus, created_at: 'soon' },
        ],
        [
            'an answered request without its key',
            () => api.requestStatus('id', 't'),
            { ...requestStatus, eph_pub: undefined },
        ],
        [
            'an opened request without its key',
            () => api.requestStatus('id', 't'),
            { ...requestStatus, state: 'opened', eph_pub: undefined },
        ],
        ['an error sent as success', () => api.respond('id', answerReq), { error: 'internal' }],
        ['an error among valid fields', () => api.getConfig(), { ...config, error: 'internal' }],
        ...['soon', '', 1798279200, null].flatMap(
            (expires_at): [string, () => Promise<unknown>, object][] => [
                [
                    `a secret expiring at ${JSON.stringify(expires_at)}`,
                    () => api.createSecret(secretReq),
                    { id: 'i', status_token: 's', expires_at },
                ],
                [
                    `a request expiring at ${JSON.stringify(expires_at)}`,
                    () => api.createRequest({ expires_in: 3600, respond_proof: 'p' }),
                    { id: 'i', manage_token: 'm', expires_at },
                ],
            ],
        ),
        ['no manage token', () => api.createRequest({ expires_in: 1, respond_proof: 'p' }), {}],
    ])('rejects %s', async (_, call, body) => {
        replyJSON(body);
        await expect(call()).rejects.toMatchObject({ code: 'invalid_response' });
    });

    it.each(['open', 'burned', 'expired'])(
        'needs no key for a request that is %s',
        async (state) => {
            replyJSON({ ...requestStatus, state, eph_pub: undefined });
            await expect(api.requestStatus('id', 't')).resolves.toMatchObject({ state });
        },
    );

    // WebKit's Response.json() rejects bad JSON with an error that isn't this realm's SyntaxError.
    it('does not depend on how the browser reports bad JSON', async () => {
        const res = new Response('<html>');
        res.json = () => Promise.reject(new Error('bad JSON'));
        vi.stubGlobal(
            'fetch',
            vi.fn(async () => res),
        );
        await expect(api.getConfig()).rejects.toMatchObject({ code: 'invalid_response' });
    });

    it('accepts 204, and only 204, where there is nothing to return', async () => {
        reply(null, 204);
        await expect(api.burnSecret('id', 't')).resolves.toBeUndefined();
        await expect(api.burnRequest('id', 't')).resolves.toBeUndefined();
        await expect(api.completeUpload('id', 't')).resolves.toBeUndefined();
        reply('<html>a proxy page</html>');
        await expect(api.burnSecret('id', 't')).rejects.toMatchObject({ code: 'invalid_response' });
    });
});

describe('failures', () => {
    it.each<[string, BodyInit | null, number, string]>([
        ['the server code', '{"error":"not_found"}', 404, 'not_found'],
        ['throttling by the server', '{"error":"rate_limited"}', 429, 'rate_limited'],
        ['throttling by a proxy', '<html></html>', 429, 'rate_limited'],
        ['throttling with some other JSON', '{"error":"slow_down"}', 429, 'rate_limited'],
        ['a null error body', 'null', 500, 'generic'],
        ['an HTML error body', '<html></html>', 502, 'generic'],
    ])('reports %s', async (_, body, status, code) => {
        reply(body, status);
        await expect(api.getConfig()).rejects.toMatchObject({ name: 'Error', status, code });
    });

    it('reports a connection that fails before or during the response as network', async () => {
        vi.stubGlobal(
            'fetch',
            vi.fn(async () => {
                throw new TypeError('fetch failed');
            }),
        );
        await expect(api.getConfig()).rejects.toMatchObject({ status: 0, code: 'network' });
        reply(
            new ReadableStream({
                start: (c) => c.error(new TypeError('terminated')),
            }),
        );
        await expect(api.getConfig()).rejects.toMatchObject({ status: 0, code: 'network' });
    });
});
