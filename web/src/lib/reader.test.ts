import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { createReader } from './reader';

const page = Object.assign(new EventTarget(), { visibilityState: 'visible' });
beforeEach(() => vi.stubGlobal('document', page));
afterEach(() => vi.unstubAllGlobals());

/** A read whose calls are settled by hand, in any order. */
function manual() {
    const calls: { resolve: (data: string) => void; reject: (err: Error) => void }[] = [];
    const read = () =>
        new Promise<string>((resolve, reject) => {
            calls.push({ resolve, reject });
        });
    return { calls, read };
}

const settled = () => new Promise((r) => setTimeout(r));

it('applies only the latest read, whatever order they finish in', async () => {
    const { calls, read } = manual();
    const reader = createReader(read);
    reader.subscribe(() => {});
    const done = reader.load();
    calls[1].resolve('new');
    await done;
    calls[0].resolve('old');
    await settled();
    expect(reader.state()).toMatchObject({ data: 'new', error: null });

    page.dispatchEvent(new Event('visibilitychange'));
    page.dispatchEvent(new Event('visibilitychange'));
    calls[3].resolve('newest');
    calls[2].reject(new Error('overtaken'));
    await settled();
    expect(reader.state()).toMatchObject({ data: 'newest', error: null });
});

it('an overtaken load finishes with the one that replaced it', async () => {
    const { calls, read } = manual();
    const reader = createReader(read);
    const first = reader.load();
    reader.load();
    calls[0].resolve('old');
    let finished = false;
    first.then(() => (finished = true));
    await settled();
    expect(finished).toBe(false);
    calls[1].resolve('new');
    await first;
    expect(reader.state().data).toBe('new');
});

it('an overtaken load does not wait for its own stalled read', async () => {
    const { calls, read } = manual();
    const reader = createReader(read);
    const finished: string[] = [];
    reader.load().then(() => finished.push('first'));
    reader.pending()!.then(() => finished.push('waiter'));
    reader.load().then(() => finished.push('second'));
    calls[1].resolve('new'); // calls[0] never settles
    await settled();
    expect(finished.sort()).toEqual(['first', 'second', 'waiter']);
    expect(reader.state().data).toBe('new');
    expect(reader.pending()).toBeUndefined();
});

it('releases whoever waits for a stalled read when the page lets go of it', async () => {
    const reader = createReader(manual().read);
    const stop = reader.subscribe(() => {});
    const waiting = reader.pending();
    stop();
    await waiting;
    expect(reader.state().data).toBeNull();
});

it('drops a read still under way when the page lets go of it', async () => {
    const { calls, read } = manual();
    const reader = createReader(read);
    const changed = vi.fn();
    const stop = reader.subscribe(changed);
    stop();
    calls[0].resolve('late');
    await settled();
    expect(changed).not.toHaveBeenCalled();
    expect(reader.state().data).toBeNull();
    page.dispatchEvent(new Event('visibilitychange'));
    expect(calls).toHaveLength(1);
});

it('data stays outdated after a change until a later read succeeds', async () => {
    const { calls, read } = manual();
    const reader = createReader(read);
    reader.subscribe(() => {});
    calls[0].resolve('before');
    await settled();
    expect(reader.state().outdated).toBe(false);

    reader.load(); // from before the change
    reader.load(true);
    expect(reader.state()).toMatchObject({ data: 'before', outdated: true });
    calls[1].resolve('before');
    calls[2].reject(new Error('offline'));
    await settled();
    expect(reader.state()).toMatchObject({ data: 'before', outdated: true });

    reader.load();
    calls[3].resolve('after');
    await settled();
    expect(reader.state()).toEqual({ data: 'after', error: null, outdated: false });
});
