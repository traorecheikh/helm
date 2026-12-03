// Request signing, exactly as CONTRACT.md section 3 and the Android interceptor (data/Net.kt):
//   METHOD \n <raw path and ?query, server prefix removed> \n <unix seconds> \n <nonce> \n <sha256 hex of the body>
// Headers: X-Helm-Device, X-Helm-Time, X-Helm-Nonce (32 lowercase hex), X-Helm-Signature (base64 DER).
import { rawToDer, toBase64, toHex } from './der'
import { SIGN } from './identity'

export interface Signer {
  deviceId: string
  privateKey: CryptoKey
}

/** Routes the agent answers without a signature. */
export function isPublic(target: string): boolean {
  const path = target.split('?')[0] ?? ''
  return path === '/health' || path.startsWith('/pair/') || path === '/notify'
}

/** The signed request target: path and query exactly as the browser sends them (already percent-encoded by URL),
 * minus the server prefix when the agent sits under a path behind a proxy (Android does the same). */
export function signedTarget(url: string, prefix = '', origin = 'http://localhost'): string {
  const u = new URL(url, origin)
  const trimmed = prefix.replace(/\/+$/, '')
  const path = trimmed && u.pathname.startsWith(`${trimmed}/`) ? u.pathname.slice(trimmed.length) : u.pathname
  return path + u.search
}

export function newNonce(): string {
  return toHex(crypto.getRandomValues(new Uint8Array(16)))
}

export async function sha256Hex(body: Uint8Array<ArrayBuffer>): Promise<string> {
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', body)))
}

export function message(method: string, target: string, time: string, nonce: string, bodyHash: string): string {
  return [method.toUpperCase(), target, time, nonce, bodyHash].join('\n')
}

export interface SignInput {
  method: string
  target: string
  body?: Uint8Array<ArrayBuffer>
  now?: number
  nonce?: string
}

export async function signHeaders(signer: Signer, input: SignInput): Promise<Record<string, string>> {
  const time = String(Math.floor((input.now ?? Date.now()) / 1000))
  const nonce = input.nonce ?? newNonce()
  const text = message(input.method, input.target, time, nonce, await sha256Hex(input.body ?? new Uint8Array()))
  const raw = new Uint8Array(await crypto.subtle.sign(SIGN, signer.privateKey, new TextEncoder().encode(text)))
  return {
    'X-Helm-Device': signer.deviceId,
    'X-Helm-Time': time,
    'X-Helm-Nonce': nonce,
    'X-Helm-Signature': toBase64(rawToDer(raw)),
  }
}

/** Signs a Request in place (headers are mutable on a Request built by fetch callers). */
export async function signRequest(request: Request, signer: Signer, prefix = ''): Promise<Request> {
  const body = request.body ? new Uint8Array(await request.clone().arrayBuffer()) : new Uint8Array()
  const headers = await signHeaders(signer, { method: request.method, target: signedTarget(request.url, prefix), body })
  for (const [k, v] of Object.entries(headers)) request.headers.set(k, v)
  return request
}
