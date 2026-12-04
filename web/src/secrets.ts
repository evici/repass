// Creating and revealing secrets: client-side encryption plus the API calls.
import * as api from './api'
import { argon2InWorker } from './crypto/argon2'
import { derive, fromB64, type Key, keyToString, newKey, openMeta, paddedLength, sealMeta, toB64 } from './crypto/envelope'

type Meta = { k: 'text'; text: string } | { k: 'file'; name: string; type: string; size: number }

const encodeMeta = (m: Meta) => new TextEncoder().encode(JSON.stringify(m))

/** Whether text fits the server's limit once wrapped, encoded, and padded. */
export function textFits(text: string, maxTextBytes: number): boolean {
  return paddedLength(encodeMeta({ k: 'text', text }).length) <= maxTextBytes
}

export interface CreatedSecret {
  id: string
  key: string // key string for the URL fragment
  statusToken: string
}

export async function createTextSecret(input: {
  text: string
  password: string
  expiresIn: number
  oneTime: boolean
}): Promise<CreatedSecret> {
  const key = newKey(input.password !== '')
  const ks = await derive(key, input.password, argon2InWorker)
  const meta = await sealMeta(ks, encodeMeta({ k: 'text', text: input.text }))
  const res = await api.createSecret({
    expires_in: input.expiresIn,
    one_time: input.oneTime,
    meta: toB64(meta),
    verifier: toB64(ks.verifier),
    key_verifier: toB64(ks.keyVerifier),
  })
  return { id: res.id, key: keyToString(key), statusToken: res.status_token }
}

export type Revealed = { kind: 'text'; text: string; oneTime: boolean } | { kind: 'unsupported' }

/** The server released the secret (consuming it if one-time) but it couldn't be decrypted or parsed. */
export class UndecryptableError extends Error {}

/** Opens and decrypts a secret. Throws api.ApiError (e.g. wrong_password, not_found). */
export async function revealSecret(id: string, key: Key, password: string): Promise<Revealed> {
  const ks = await derive(key, password, argon2InWorker)
  const res = await api.openSecret(id, { key_verifier: toB64(ks.keyVerifier), verifier: toB64(ks.verifier) })
  let meta: Meta
  try {
    meta = JSON.parse(new TextDecoder().decode(await openMeta(ks, fromB64(res.meta))))
  } catch {
    throw new UndecryptableError()
  }
  if (meta.k === 'text' && typeof meta.text === 'string') return { kind: 'text', text: meta.text, oneTime: res.one_time }
  return { kind: 'unsupported' }
}

/** The creator's private status link; the token stays in the fragment. */
export const statusURL = (secret: CreatedSecret) =>
  `${location.origin}/status/${encodeURIComponent(secret.id)}#${secret.statusToken}`

export const secretURL = (id: string, key?: string) =>
  `${location.origin}/s/${encodeURIComponent(id)}${key ? `#${key}` : ''}`
