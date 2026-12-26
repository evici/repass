import { afterEach, describe, expect, it, vi } from 'vitest';
import { fromHex, generateRequestKeyPair, toB64 } from './crypto/envelope';
import { BadAnswerError, createRequest, openAnswer } from './requests';

afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
});

describe('createRequest', () => {
    it.each([
        ['the server expiry', '2026-12-26T11:00:30Z', '2026-12-26T11:00:30Z', false],
        ['an approximate one for an older server', undefined, '2026-12-26T11:00:00Z', true],
    ])('returns %s', async (_, expires_at, at, approximate) => {
        vi.useFakeTimers({ toFake: ['Date'], now: Date.parse('2026-12-26T10:00:00Z') });
        vi.spyOn(globalThis, 'fetch').mockImplementation(async () => {
            vi.setSystemTime(Date.now() + 60_000); // a slow response
            return Response.json({ id: 'i', manage_token: 'm', expires_at });
        });
        const { expiry } = await createRequest({ label: '', expiresIn: 3600 });
        expect(expiry).toEqual({ at: Date.parse(at), approximate });
    });
});

describe('openAnswer', () => {
    it('rejects a low-order or malformed answer key without consuming the answer', async () => {
        const fetch = vi.spyOn(globalThis, 'fetch');
        const { privateKey } = await generateRequestKeyPair();
        for (const ephPub of [
            toB64(fromHex('01'.padEnd(64, '0'))),
            toB64(new Uint8Array(31)),
            '!!',
        ]) {
            await expect(
                openAnswer('id', privateKey, 'token', ephPub),
                ephPub,
            ).rejects.toBeInstanceOf(BadAnswerError);
        }
        expect(fetch).not.toHaveBeenCalled();
    });
});
