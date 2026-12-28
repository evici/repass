import { ApiError } from '@/api';

const explained = [
    'network',
    'rate_limited',
    'invalid_response',
    'auth_required',
    'too_large',
    'invalid_expiry',
    'wrong_password',
    'wrong_key',
] as const;

/** The message key for a failed call. */
export function errorKey(err: unknown) {
    const code = err instanceof ApiError && explained.find((c) => c === err.code);
    return code ? (`errors.${code}` as const) : 'errors.generic';
}
