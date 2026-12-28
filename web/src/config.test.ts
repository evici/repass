import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const config = (user: string | null) => ({
    max_text_bytes: 1,
    max_file_bytes: 1,
    expiry_presets: [3600],
    allow_custom_expiry: true,
    min_expiry: 60,
    max_expiry: 3600,
    auth: { required: false, login: true, user, notify: false },
});

const page = Object.assign(new EventTarget(), { visibilityState: 'visible' });
const fetch = vi.fn<() => Promise<Response>>();
let shared: typeof import('./config');

beforeEach(async () => {
    vi.stubGlobal('document', page);
    vi.stubGlobal('fetch', fetch);
    fetch.mockReset();
    vi.resetModules(); // a fresh page
    shared = await import('./config');
});
afterEach(() => vi.unstubAllGlobals());

/** A response that is delivered by hand. */
function heldResponse() {
    let resolve!: (response: Response) => void;
    const promise = new Promise<Response>((r) => (resolve = r));
    return { promise, resolve };
}

const user = () => shared.configState().data?.auth.user;

it('fetches the config once for every subscriber', async () => {
    fetch.mockImplementation(async () => Response.json(config('a@example.com')));
    const changed = vi.fn();
    const stops = [shared.subscribeConfig(changed), shared.subscribeConfig(() => {})];
    await vi.waitFor(() => expect(user()).toBe('a@example.com'));
    stops.push(shared.subscribeConfig(() => {})); // a component mounted later
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(changed).toHaveBeenCalledTimes(1);
    stops.forEach((stop) => stop());
});

it('does not keep a failure: loading again recovers', async () => {
    fetch.mockRejectedValueOnce(new TypeError('fetch failed'));
    const stop = shared.subscribeConfig(() => {});
    await vi.waitFor(() => expect(shared.configState().error).toMatchObject({ code: 'network' }));
    fetch.mockImplementation(async () => Response.json(config(null)));
    await shared.loadConfig();
    expect(shared.configState()).toEqual({ data: config(null), error: null, outdated: false });
    stop();
});

it('asks again when the tab is shown while an older answer is under way', async () => {
    const old = heldResponse();
    fetch.mockReturnValueOnce(old.promise);
    fetch.mockImplementation(async () => Response.json(config('b@example.com')));
    const stop = shared.subscribeConfig(() => {});
    page.dispatchEvent(new Event('visibilitychange'));
    await vi.waitFor(() => expect(user()).toBe('b@example.com'));
    old.resolve(Response.json(config('a@example.com')));
    await new Promise((r) => setTimeout(r));
    expect(user()).toBe('b@example.com');
    expect(fetch).toHaveBeenCalledTimes(2);
    stop();
});

it('confirms the account before it is acted on', async () => {
    fetch.mockImplementation(async () => Response.json(config('a@example.com')));
    const stop = shared.subscribeConfig(() => {});
    await vi.waitFor(() => expect(user()).toBe('a@example.com'));
    await expect(shared.confirmConfig()).resolves.toEqual(config('a@example.com'));
    expect(fetch).toHaveBeenCalledTimes(2); // asked again, though nothing hinted at a change

    const next = heldResponse();
    fetch.mockReturnValueOnce(next.promise);
    page.dispatchEvent(new Event('visibilitychange'));
    const confirmed = shared.confirmConfig();
    expect(fetch).toHaveBeenCalledTimes(3); // waits for the load under way
    fetch.mockImplementation(async () => Response.json(config('c@example.com')));
    next.resolve(Response.json(config('b@example.com')));
    await expect(confirmed).resolves.toEqual(config('c@example.com'));
    expect(fetch).toHaveBeenCalledTimes(4); // that answer may be old by now

    fetch.mockRejectedValue(new TypeError('fetch failed'));
    await shared.loadConfig();
    await expect(shared.confirmConfig()).rejects.toMatchObject({ code: 'network' });
    stop();
});

describe('sendAs', () => {
    const as = (user: string | null, notify = user !== null) => {
        const c = config(user);
        return { ...c, auth: { ...c.auth, notify } };
    };
    const a = as('a@example.com');

    /** Runs a send whose preparation lasts until during() is done; returns what became of it. */
    async function send(during: () => Promise<void>) {
        fetch.mockImplementation(async () => Response.json(a));
        const stop = shared.subscribeConfig(() => {});
        await vi.waitFor(() => expect(user()).toBe('a@example.com'));
        const post = vi.fn();
        const result = await shared
            .sendAs('a@example.com', async (consent) => {
                await during();
                await consent();
                post();
            })
            .catch((err: unknown) => err);
        stop();
        return { result, sent: post.mock.calls.length };
    }
    const becomes = async (next: ReturnType<typeof as>) => {
        fetch.mockImplementation(async () => Response.json(next));
        await shared.loadConfig();
    };

    it('goes ahead while the account stays the same', async () => {
        expect(await send(() => becomes(a))).toEqual({ result: undefined, sent: 1 });
    });

    it.each([
        ['another account', [as('b@example.com')]],
        ['another account and back', [as('b@example.com'), a]],
        ['logged out and back', [as(null), a]],
        ['email unavailable and back', [as('a@example.com', false), a]],
    ])('stops after a change during preparation: %s', async (_name, seen) => {
        const { result, sent } = await send(async () => {
            for (const next of seen) await becomes(next);
        });
        expect(result).toBeInstanceOf(shared.AccountChangedError);
        expect(sent).toBe(0);
    });

    // Another visible window can change the account without an event in this one.
    it.each([
        ['another account', as('b@example.com')],
        ['logged out', as(null)],
        ['email unavailable', as('a@example.com', false)],
    ])('stops after a change that no event announced: %s', async (_name, next) => {
        const { result, sent } = await send(async () => {
            fetch.mockImplementation(async () => Response.json(next));
        });
        expect(result).toBeInstanceOf(shared.AccountChangedError);
        expect(sent).toBe(0);
    });

    it('stops if the fresh check fails', async () => {
        const { result, sent } = await send(async () => {
            fetch.mockRejectedValue(new TypeError('fetch failed'));
        });
        expect(result).toMatchObject({ code: 'network' });
        expect(sent).toBe(0);
    });

    it('waits for a check started during preparation', async () => {
        const { result, sent } = await send(async () => {
            const next = heldResponse();
            fetch.mockReturnValueOnce(next.promise);
            page.dispatchEvent(new Event('visibilitychange'));
            setTimeout(() => next.resolve(Response.json(as('b@example.com'))));
        });
        expect(result).toBeInstanceOf(shared.AccountChangedError);
        expect(sent).toBe(0);
    });

    it('stops if the account cannot be checked after preparation', async () => {
        const { result, sent } = await send(async () => {
            fetch.mockRejectedValue(new TypeError('fetch failed'));
            await shared.loadConfig();
        });
        expect(result).toMatchObject({ code: 'network' });
        expect(sent).toBe(0);
    });
});

it('picks up an account change when the tab is shown again, and marks it outdated if that fails', async () => {
    fetch.mockImplementation(async () => Response.json(config('a@example.com')));
    const stop = shared.subscribeConfig(() => {});
    await vi.waitFor(() => expect(user()).toBe('a@example.com'));

    fetch.mockImplementation(async () => Response.json(config('b@example.com')));
    page.dispatchEvent(new Event('visibilitychange'));
    await vi.waitFor(() => expect(user()).toBe('b@example.com'));

    fetch.mockRejectedValue(new TypeError('fetch failed'));
    await shared.loadConfig();
    expect(user()).toBe('b@example.com');
    expect(shared.configState()).toMatchObject({ outdated: true, error: { code: 'network' } });

    stop();
    fetch.mockClear();
    page.dispatchEvent(new Event('visibilitychange'));
    expect(fetch).not.toHaveBeenCalled();
});
