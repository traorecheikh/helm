// The phone's identity: a P-256 key pair made by WebCrypto with a NON-extractable private key, kept in IndexedDB
// (structured clone keeps the CryptoKey usable without ever exposing its bytes), plus the pairing result.
import { createStore, del, get, set, type UseStore } from 'idb-keyval'
import { toBase64, toHex } from './der'

export type Role = 'owner' | 'member'

/** What pairing gave us. `role` comes from the claim (owner) or the approval (member). */
export interface Session {
  deviceId: string
  role: Role
  name: string
  pairedAt: number
}

/** A request to join that waits for the owner (survives a reload). */
export interface Pending {
  requestId: string
  fingerprint: string
  name: string
}

/** Key/value storage, IndexedDB in the app, a Map in tests. */
export interface Kv {
  get<T>(key: string): Promise<T | undefined>
  set(key: string, value: unknown): Promise<void>
  del(key: string): Promise<void>
}

export function idbKv(store: UseStore = createStore('helm', 'keys')): Kv {
  return {
    get: (key) => get(key, store),
    set: (key, value) => set(key, value, store),
    del: (key) => del(key, store),
  }
}

export function memoryKv(): Kv {
  const map = new Map<string, unknown>()
  return {
    get: async <T,>(key: string) => map.get(key) as T | undefined,
    set: async (key, value) => void map.set(key, value),
    del: async (key) => void map.delete(key),
  }
}

let kv: Kv | null = null
const store = (): Kv => (kv ??= idbKv())
/** Tests swap the storage. */
export function useKv(next: Kv): void {
  kv = next
}

const KEY = 'device-key'
const SESSION = 'session'
const PENDING = 'pending'

export const ECDSA = { name: 'ECDSA', namedCurve: 'P-256' } as const
export const SIGN = { name: 'ECDSA', hash: 'SHA-256' } as const

export async function generateKey(): Promise<CryptoKeyPair> {
  // extractable: false applies to the private key; the public key stays exportable (SPKI) by design.
  return crypto.subtle.generateKey(ECDSA, false, ['sign', 'verify'])
}

/** The device key, created once. */
export async function deviceKey(): Promise<CryptoKeyPair> {
  const existing = await store().get<CryptoKeyPair>(KEY)
  if (existing?.privateKey && existing.publicKey) return existing
  const key = await generateKey()
  await store().set(KEY, key)
  return key
}

/** Base64 DER SubjectPublicKeyInfo, the format Python `parse_pubkey` (load_der_public_key) expects. */
export async function publicKeyB64(key: CryptoKeyPair): Promise<string> {
  return toBase64(new Uint8Array(await crypto.subtle.exportKey('spki', key.publicKey)))
}

/** Same as the agent's `fingerprint()`: first 10 hex of SHA-256(DER), upper case, as `XXXXX-XXXXX`. */
export async function fingerprint(spkiB64: string): Promise<string> {
  const der = Uint8Array.from(atob(spkiB64), (c) => c.charCodeAt(0))
  const hex = toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', der))).slice(0, 10).toUpperCase()
  return `${hex.slice(0, 5)}-${hex.slice(5)}`
}

export const loadSession = (): Promise<Session | undefined> => store().get<Session>(SESSION)
export const saveSession = (s: Session): Promise<void> => store().set(SESSION, s)
export const loadPending = (): Promise<Pending | undefined> => store().get<Pending>(PENDING)
export const savePending = (p: Pending): Promise<void> => store().set(PENDING, p)
export const clearPending = (): Promise<void> => store().del(PENDING)

/** Forget this server: the session, the waiting request and the key (a new pairing makes a new key). */
export async function forget(): Promise<void> {
  await Promise.all([store().del(SESSION), store().del(PENDING), store().del(KEY)])
  if (typeof caches !== 'undefined') await caches.delete('helm-api').catch(() => false)
}
