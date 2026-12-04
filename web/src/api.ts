// Client for the repass HTTP API (SPEC "HTTP API v1").

export interface Config {
  max_text_bytes: number
  expiry_presets: number[]
  allow_custom_expiry: boolean
  min_expiry: number
  max_expiry: number
}

export interface CreateSecretRequest {
  expires_in: number
  one_time: boolean
  meta: string
  verifier: string
  key_verifier: string
}

export interface OpenedSecret {
  meta: string
  one_time: boolean
  file_size?: number
  download_token?: string
}

/** A non-2xx response; code is the server's error code, or "network". */
export class ApiError extends Error {
  readonly status: number
  readonly code: string
  constructor(status: number, code: string) {
    super(`api: ${status} ${code}`)
    this.status = status
    this.code = code
  }
}

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  let res: Response
  try {
    res = await fetch(path, {
      method,
      headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    })
  } catch {
    throw new ApiError(0, 'network')
  }
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new ApiError(res.status, typeof data.error === 'string' ? data.error : 'generic')
  return data as T
}

export const getConfig = () => call<Config>('GET', '/api/config')

export const createSecret = (req: CreateSecretRequest) =>
  call<{ id: string; status_token: string }>('POST', '/api/secrets', req)

export const openSecret = (id: string, verifiers: { key_verifier: string; verifier: string }) =>
  call<OpenedSecret>('POST', `/api/secrets/${encodeURIComponent(id)}/open`, verifiers)
