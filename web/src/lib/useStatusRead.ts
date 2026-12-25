import { useState, useSyncExternalStore } from 'react';
import { createReader, type Reader } from './reader';

/**
 * Reads a status on mount, when the tab becomes visible, and on load(); see
 * createReader. The first render's read is kept. null, for an unusable link,
 * reads nothing.
 */
export function useStatusRead<T>(
    read: (() => Promise<T>) | null,
    options?: { onVisible: boolean },
) {
    const [reader] = useState((): Reader<T> => {
        const r = createReader(
            read ?? (() => Promise.reject(new Error('nothing to read'))),
            options,
        );
        return read ? r : { ...r, subscribe: () => () => {}, load: async () => {} };
    });
    return { ...useSyncExternalStore(reader.subscribe, reader.state), load: reader.load };
}
