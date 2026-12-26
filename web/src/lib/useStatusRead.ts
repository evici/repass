import { useState, useSyncExternalStore } from 'react';
import { ApiError } from '@/api';
import { createReader, type Reader } from './reader';

/**
 * Whether a failed burn may have changed the state all the same: anything but
 * the server's refusal (4xx). not_found is no refusal: there is nothing left.
 */
export const burnUncertain = (err: unknown) =>
    !(err instanceof ApiError && err.status >= 400 && err.status < 500 && err.status !== 404);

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
