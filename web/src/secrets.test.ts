import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import transfer from '../../testdata/vectors/transfer.json';
import { derive, newKey, sealMeta, toB64 } from './crypto/envelope';
import { createSecret, decryptOpened, UndecryptableError } from './secrets';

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

describe("a created secret's expiry", () => {
    const minute = 60_000;
    const start = Date.parse('2026-12-26T10:00:00Z');
    let uploads = 0;

    beforeEach(() => {
        uploads = 0;
        vi.useFakeTimers({ toFake: ['Date'], now: start });
        // Stands in for the file worker: the upload takes ten minutes.
        vi.stubGlobal(
            'Worker',
            class {
                onmessage?: (e: { data: object }) => void;
                postMessage() {
                    uploads++;
                    vi.setSystemTime(Date.now() + 10 * minute);
                    queueMicrotask(() => this.onmessage?.({ data: { type: 'done' } }));
                }
                terminate() {}
            },
        );
    });
    afterEach(() => {
        vi.useRealTimers();
        vi.unstubAllGlobals();
    });

    /** Creates a one-hour file secret; the server takes a minute to answer. */
    const create = (expires_at?: string) => {
        vi.stubGlobal(
            'fetch',
            vi.fn(async () => {
                vi.setSystemTime(Date.now() + minute);
                return Response.json({
                    id: 'i',
                    status_token: 's',
                    upload_token: 'u',
                    expires_at,
                });
            }),
        );
        return createSecret({
            text: '',
            file: new File(['synthetic'], 'synthetic.txt'),
            password: '',
            expiresIn: 3600,
            oneTime: true,
        });
    };

    it('is what the server says, however long the upload takes', async () => {
        const { expiry } = await create('2026-12-26T11:00:30Z');
        expect(uploads).toBe(1);
        expect(expiry).toEqual({
            at: Date.parse('2026-12-26T11:00:30Z'),
            approximate: false,
        });
    });

    it('is at most a second before the server drops the secret', async () => {
        const { now, expires_in, response } = transfer.create;
        const { expiry } = await create(response.expires_at);
        const early = Date.parse(now) + expires_in * 1000 - expiry.at;
        expect(expiry.approximate).toBe(false);
        expect(early).toBeGreaterThanOrEqual(0);
        expect(early).toBeLessThan(1000);
    });

    it('does not depend on the clock of this device', async () => {
        for (const skew of [-3 * 3600_000, 48 * 3600_000]) {
            vi.setSystemTime(start + skew);
            expect((await create('2026-12-26T11:00:30Z')).expiry).toEqual({
                at: Date.parse('2026-12-26T11:00:30Z'),
                approximate: false,
            });
        }
    });

    it('is approximate for an older server, and counted from before the request', async () => {
        expect((await create()).expiry).toEqual({
            at: Date.parse('2026-12-26T11:00:00Z'),
            approximate: true,
        });
        expect(uploads).toBe(1);
    });
});
