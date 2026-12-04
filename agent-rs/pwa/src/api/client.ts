// The API client, generated from agent-rs/openapi.json (schema.d.ts) and driven by openapi-fetch. One middleware signs
// every request and sends the language; the agent answers errors as {"error": "..."} (translated when French).
import createClient, { type Middleware } from 'openapi-fetch'
import type { components, paths } from './schema'
import { isPublic, signedTarget, signRequest, type Signer } from './sign'

export type Schemas = components['schemas']

export class ApiError extends Error {
  readonly status: number
  constructor(status: number, message: string) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
  /** The fetch itself failed: offline, DNS, TLS, agent down. */
  get offline(): boolean {
    return this.status === 0
  }
}

/** 401 messages that mean this phone is no longer paired (English, and French for `unknown device`). */
const UNPAIRED = new Set(['revoked', 'unknown device', 'appareil inconnu'])

interface Auth {
  signer: Signer | null
  lang: string
  /** Called when the agent says this phone is revoked or unknown: the app goes back to pairing. */
  onUnpaired: () => void
  /** `/helm` when the page came through a proxy that strips that prefix (Traefik or Caddy at https://<domain>/helm/):
   * every call goes under it and is signed without it. Empty when the agent serves the page itself. */
  prefix: string
}

/** The prefix the agent wrote in the page (`<meta name="helm-prefix">`), only if it is a plain absolute path. */
export function readPrefix(doc: Document | undefined = typeof document !== 'undefined' ? document : undefined): string {
  const value = doc?.querySelector('meta[name="helm-prefix"]')?.getAttribute('content') ?? ''
  return /^(\/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)+$/.test(value) && !value.split('/').includes('..') ? value : ''
}

export const auth: Auth = { signer: null, lang: 'en', onUnpaired: () => {}, prefix: readPrefix() }

/** Keeps `:` `@` and `/` readable in path parameters, like the Android client: the agent reads the raw path
 * (`/shield/ip/2001:db8::1`, `/coolify/projects/<id>/environments`) without percent-decoding it. */
export function encodePathParam(value: unknown): string {
  return encodeURIComponent(String(value)).replace(/%(3A|40|2F|2C)/gi, (m) => decodeURIComponent(m))
}

export function pathSerializer(pathname: string, params: Record<string, unknown>): string {
  return pathname.replace(/\{([^}]+)\}/g, (_, name: string) => encodePathParam(params[name] ?? ''))
}

/** The request moved under `prefix` (the URL of a Request cannot change, so it is rebuilt with the same body). */
async function underPrefix(request: Request, prefix: string): Promise<Request> {
  const url = new URL(request.url)
  if (!prefix || url.pathname === prefix || url.pathname.startsWith(`${prefix}/`)) return request
  url.pathname = prefix + url.pathname
  const body = request.method === 'GET' || request.method === 'HEAD' ? undefined : await request.arrayBuffer()
  return new Request(url, { method: request.method, headers: request.headers, body, signal: request.signal })
}

async function prepare(original: Request): Promise<Request> {
  const request = await underPrefix(original, auth.prefix)
  request.headers.set('Accept-Language', auth.lang)
  const target = signedTarget(request.url, auth.prefix).split('?')[0] ?? ''
  if (!auth.signer || isPublic(target)) return request
  return signRequest(request, auth.signer, auth.prefix)
}

/** A 401 "revoked" / "unknown device" unpairs this phone, but only when it answers a request signed by the device
 * paired now: a late answer to a request of an older pairing (or of no pairing) changes nothing. */
async function inspect(request: Request, response: Response): Promise<void> {
  if (response.status !== 401) return
  const device = request.headers.get('X-Helm-Device')
  if (!device || device !== auth.signer?.deviceId) return
  const body = await response
    .clone()
    .json()
    .catch(() => null)
  const error = (body as { error?: unknown } | null)?.error
  if (typeof error === 'string' && UNPAIRED.has(error)) auth.onUnpaired()
}

export const signer: Middleware = {
  onRequest: ({ request }) => prepare(request),
  onResponse: async ({ request, response }) => {
    await inspect(request, response)
    return response
  },
}

const origin = (): string => (typeof location !== 'undefined' ? location.origin : 'http://localhost')

// fetch is looked up per call (not captured at load), so a service worker, a test double or a polyfill applies.
export const api = createClient<paths>({ baseUrl: origin(), pathSerializer, fetch: (request: Request) => globalThis.fetch(request) })
api.use(signer)

/** openapi-fetch result to data, or a thrown ApiError with the agent's message. */
export async function call<T>(pending: Promise<{ data?: T; error?: unknown; response: Response }>): Promise<T> {
  let result: { data?: T; error?: unknown; response: Response }
  try {
    result = await pending
  } catch (e) {
    throw toApiError(e)
  }
  if (result.response.ok) return result.data as T
  throw new ApiError(result.response.status, errorText(result.error, result.response))
}

function errorText(error: unknown, response: Response): string {
  const msg = (error as { error?: unknown } | null)?.error
  if (typeof msg === 'string' && msg) return msg
  return response.status === 503 && !error ? 'Busy, try again' : `HTTP ${response.status}`
}

export function toApiError(e: unknown): ApiError {
  if (e instanceof ApiError) return e
  if (e instanceof DOMException && e.name === 'AbortError') return new ApiError(-1, 'aborted')
  return new ApiError(0, e instanceof Error ? e.message : String(e))
}

/** A signed fetch for what the typed client cannot express: the Dokploy / Coolify passthrough (free-form query and
 * any JSON answer) and the SSE streams. `target` is the path and query, relative to the origin root. */
export async function rawFetch(method: string, target: string, body?: unknown, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers)
  if (body !== undefined) headers.set('Content-Type', 'application/json')
  const request = new Request(new URL(target, origin()), {
    ...init,
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  let response: Response
  let signed: Request
  try {
    signed = await prepare(request)
    response = await fetch(signed)
  } catch (e) {
    throw toApiError(e)
  }
  await inspect(signed, response)
  return response
}

/** rawFetch, then JSON or an ApiError. */
export async function rawJson<T>(method: string, target: string, body?: unknown): Promise<T> {
  const response = await rawFetch(method, target, body)
  const text = await response.text()
  let data: unknown = null
  try {
    data = text ? JSON.parse(text) : null
  } catch {
    data = text
  }
  if (!response.ok) throw new ApiError(response.status, errorText(data, response))
  return data as T
}

/** `?a=1&b=2` from pairs, skipping empty values. */
export function qs(params: Record<string, string | number | undefined>): string {
  const p = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== '') p.set(k, String(v))
  const s = p.toString()
  return s ? `?${s}` : ''
}
