import { afterEach, describe, expect, it, vi } from 'vitest';
import { fromHex, generateRequestKeyPair, toB64 } from './crypto/envelope';
import { BadAnswerError, openAnswer } from './requests';

afterEach(() => vi.restoreAllMocks());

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
