// The server config, fetched once per page and shared by its components. It
// names the logged-in user, who may change in another tab, so it is kept in
// memory only and is outdated while, and if, it can't be fetched again.
import { useState, useSyncExternalStore } from 'react';
import { type AuthState, type Config, getConfig } from './api';
import { createReader } from './lib/reader';

const reader = createReader(getConfig, { distrust: true });

export const configState = reader.state;
export const subscribeConfig = reader.subscribe;
export const loadConfig = () => reader.load();

/**
 * The config with the account as it is now. Always asks the server: another
 * window can change the account without any event in this one. A read under way
 * is awaited first, so that its answer is seen too. Throws ApiError if the
 * account can't be checked.
 */
export async function confirmConfig(): Promise<Config> {
    await reader.pending();
    await reader.load();
    const { data, error, outdated } = reader.state();
    if (!data || outdated) throw error;
    return data;
}

export function useConfig() {
    const { data: config, error, outdated } = useSyncExternalStore(subscribeConfig, configState);
    return { config, error, outdated };
}

/** Thrown when an account's choice to be emailed no longer stands. */
export class AccountChangedError extends Error {}

/** The account that can be emailed, if any. */
const emailable = (auth: AuthState | undefined) => (auth?.notify ? auth.user : null);

/**
 * Runs send for an account that asked to be emailed. send awaits consent as
 * the last step before the request: it throws AccountChangedError if any other
 * account was seen since the start, even if the first one is back, and
 * ApiError if the account can't be checked now.
 */
export async function sendAs<T>(
    account: string,
    send: (consent: () => Promise<void>) => Promise<T>,
): Promise<T> {
    let stands = true;
    const check = () => {
        if (emailable(configState().data?.auth) !== account) stands = false;
    };
    const stop = subscribeConfig(check);
    check();
    try {
        return await send(async () => {
            await confirmConfig();
            if (!stands) throw new AccountChangedError();
        });
    } finally {
        stop();
    }
}

/**
 * The choice to be emailed. It belongs to the account that made it, and is
 * forgotten once that account is logged out or can't be emailed any more.
 * withNotify runs send with that choice: see sendAs if it is on.
 */
export function useNotifyChoice(auth: AuthState | undefined) {
    const account = emailable(auth);
    const [chosenBy, setChosenBy] = useState<string | null>(null);
    if (chosenBy !== null && chosenBy !== account) setChosenBy(null);
    const notify = chosenBy !== null && chosenBy === account;
    return {
        offered: account !== null,
        notify,
        setNotify: (on: boolean) => setChosenBy(on ? account : null),
        withNotify: <T>(send: (consent?: () => Promise<void>) => Promise<T>) =>
            notify ? sendAs(chosenBy, send) : send(),
    };
}
