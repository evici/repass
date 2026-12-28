// Reads server state that can change behind the page's back.

export interface ReadState<T> {
    data: T | null;
    error: unknown; // why the last read failed; earlier data is kept
    outdated: boolean; // data is from before a change and must not be acted on
}

export interface Reader<T> {
    state(): ReadState<T>;
    /** Calls changed on every new state. The first subscriber starts the first read. */
    subscribe(changed: () => void): () => void;
    /**
     * Reads again, dropping any read under way. changed marks the current data
     * outdated until a read succeeds. Resolves, never rejects, once the latest
     * read is done.
     */
    load(changed?: boolean): Promise<void>;
    /** Resolves once no read is under way; undefined if none is. */
    pending(): Promise<void> | undefined;
}

/**
 * Only the most recent read may set the state. While subscribed to, it reads
 * again when the tab becomes visible, unless onVisible is false. With distrust,
 * every new read marks the earlier data outdated.
 */
export function createReader<T>(
    read: () => Promise<T>,
    { onVisible = true, distrust = false } = {},
): Reader<T> {
    let state: ReadState<T> = { data: null, error: null, outdated: false };
    let latest = 0;
    // Shared by every read since the last one that finished, and resolved by the
    // latest: an overtaken read that never ends must not hold anyone up.
    let pending: { done: Promise<void>; finish: () => void } | undefined;
    const listeners = new Set<() => void>();

    const set = (next: ReadState<T>) => {
        state = next;
        listeners.forEach((changed) => changed());
    };

    const run = async (seq: number): Promise<void> => {
        let next: () => ReadState<T>;
        try {
            const data = await read();
            next = () => ({ data, error: null, outdated: false });
        } catch (error) {
            next = () => ({ ...state, error });
        }
        if (seq !== latest) return;
        const finished = pending;
        pending = undefined;
        set(next());
        finished?.finish();
    };

    const load = (changed = distrust) => {
        if (changed && state.data !== null && !state.outdated) set({ ...state, outdated: true });
        if (!pending) {
            let finish!: () => void;
            const done = new Promise<void>((r) => (finish = r));
            pending = { done, finish };
        }
        const { done } = pending;
        run(++latest);
        return done;
    };

    const visible = () => {
        if (document.visibilityState === 'visible') load();
    };

    return {
        state: () => state,
        load,
        pending: () => pending?.done,
        subscribe(changed) {
            listeners.add(changed);
            if (listeners.size === 1) {
                if (onVisible) document.addEventListener('visibilitychange', visible);
                if (state.data === null && !pending) load();
            }
            return () => {
                listeners.delete(changed);
                if (listeners.size > 0) return;
                document.removeEventListener('visibilitychange', visible);
                latest++; // drop what is still under way
                pending?.finish();
                pending = undefined;
            };
        },
    };
}
