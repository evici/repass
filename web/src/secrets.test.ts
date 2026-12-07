import { describe, expect, it } from 'vitest';
import { derive, newKey, sealMeta, toB64 } from './crypto/envelope';
import { decryptOpened, UndecryptableError } from './secrets';

describe('decryptOpened', () => {
    it('reports any meta that is not a text or file object as undecryptable', async () => {
        const ks = await derive(newKey(false), '');
        for (const plain of ['null', '5', '"text"', '[]', '{"k":"text"}']) {
            const meta = toB64(await sealMeta(ks, new TextEncoder().encode(plain)));
            await expect(
                decryptOpened('id', ks, { meta, one_time: true }),
                plain,
            ).rejects.toBeInstanceOf(UndecryptableError);
        }
    });
});
