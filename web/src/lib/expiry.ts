/** When something created on the server expires. */
export interface Expiry {
    at: number; // unix ms
    approximate: boolean; // worked out from this device's clock
}

/**
 * The expiry the server returned. An older server returns none: then it is
 * estimated from sentAt, this device's time right before the request, because
 * the server starts counting when it accepts the create, not after an upload.
 */
export const expiryOf = (
    expiresAt: string | undefined,
    sentAt: number,
    expiresIn: number,
): Expiry =>
    expiresAt === undefined
        ? { at: sentAt + expiresIn * 1000, approximate: true }
        : { at: Date.parse(expiresAt), approximate: false };
