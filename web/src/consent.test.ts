import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createRequest } from './requests';
import { createSecret } from './secrets';

const events: string[] = [];
const bodies: Record<string, unknown>[] = [];

beforeEach(() => {
    events.length = 0;
    bodies.length = 0;
    const subtle = crypto.subtle as unknown as Record<
        string,
        (...args: unknown[]) => Promise<unknown>
    >;
    for (const method of ['generateKey', 'exportKey', 'importKey', 'deriveBits', 'encrypt']) {
        const original = subtle[method].bind(subtle);
        vi.spyOn(subtle, method).mockImplementation(async (...args) => {
            const result = await original(...args);
            await new Promise((r) => setTimeout(r)); // slow enough for the account to change
            events.push('prepared');
            return result;
        });
    }
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (_url, init) => {
        events.push('post');
        bodies.push(JSON.parse(String(init?.body)));
        return Response.json({ id: 'id', status_token: 's', manage_token: 'm' }, { status: 201 });
    });
});
afterEach(() => vi.restoreAllMocks());

describe.each([
    [
        'createSecret',
        (notify?: () => Promise<void>) =>
            createSecret({ text: 'x', password: '', expiresIn: 3600, oneTime: true, notify }),
    ],
    [
        'createRequest',
        (notify?: () => Promise<void>) => createRequest({ label: 'x', expiresIn: 3600, notify }),
    ],
])('%s', (_name, create) => {
    it('asks for consent once everything is prepared, right before sending', async () => {
        await create(async () => void events.push('consent'));
        expect(events.slice(-3)).toEqual(['prepared', 'consent', 'post']);
        expect(events.filter((e) => e === 'consent')).toHaveLength(1);
        expect(bodies[0].notify).toBe(true);
    });

    it('sends nothing without consent', async () => {
        const refused = new Error('refused');
        await expect(create(() => Promise.reject(refused))).rejects.toBe(refused);
        expect(bodies).toHaveLength(0);
    });

    it('does not ask for email unless told to', async () => {
        await create();
        expect(bodies[0]).not.toHaveProperty('notify');
    });
});
