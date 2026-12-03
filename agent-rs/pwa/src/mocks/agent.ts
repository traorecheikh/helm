// An in-memory mock of the Helm agent for Vitest (msw/node) and the e2e build (msw/browser). It checks the request
// signature for real (WebCrypto, DER -> raw r||s), keeps paired phones with their role, and holds the state the
// journeys change (bans, lockdown, geo blocks, pending phones). Tests drive it through `agent`.
import { derToRaw, fromBase64, toHex } from '@/api/der'
import type { components } from '@/api/schema'

type S = components['schemas']

export interface MockDevice {
  deviceId: string
  name: string
  role: 'owner' | 'member'
  pubkey: string
  revoked: boolean
  addedAt: number
  lastSeenAt: number
}

export interface MockRequest {
  requestId: string
  pubkey: string
  name: string
  status: 'pending' | 'approved' | 'denied' | 'expired'
  deviceId: string | null
  polls: number
}

export interface Failure {
  status: number
  error: string
  /** Fail this many times then answer normally (default: forever). */
  times?: number
}

interface Subscriber {
  push: (frame: string) => void
  close: () => void
}

export const PAIR_CODE = 'K7Q2M9X4PA'

function fresh() {
  return {
    code: PAIR_CODE,
    devices: new Map<string, MockDevice>(),
    requests: new Map<string, MockRequest>(),
    nonces: new Set<string>(),
    /** Approve a waiting phone after this many /pair/status polls (e2e); null: only `approve()`. */
    autoApproveAfter: null as number | null,
    /** Errors to answer, keyed `METHOD /path` (path without query). */
    failures: new Map<string, Failure>(),
    /** Every call that reached a route (after the signature): `METHOD /path?query`. */
    calls: [] as string[],
    /** Bodies of the writes, keyed `METHOD /path`. */
    bodies: new Map<string, unknown>(),
    bans: new Set<string>(['203.0.113.7', '198.51.100.23']),
    allowed: new Set<string>(),
    panicUntil: null as number | null,
    originLock: false,
    lowTrust: false,
    blocked: [] as string[],
    autoReboot: false,
    scheduledReboot: null as number | null,
    logwatch: { enabled: true, burst: 20 },
    notes: new Map<string, string>([['app-karma', 'Restart after 3 a.m. backup']]),
    appStatus: 'done',
    subscribers: new Set<Subscriber>(),
    /** Skip the signature check (unit tests that build requests by hand). */
    trustAll: false,
  }
}

export type AgentState = ReturnType<typeof fresh>

export const agent: AgentState & {
  fail: (route: string, status: number, error: string, times?: number) => void
  approve: (requestId?: string) => void
  deny: (requestId?: string) => void
  revoke: (deviceId: string) => void
  emit: (type: string, data: Record<string, unknown>) => void
  endStreams: () => void
} = Object.assign(fresh(), {
  fail(route: string, status: number, error: string, times?: number) {
    agent.failures.set(route, { status, error, times })
  },
  approve(requestId?: string) {
    const req = requestId ? agent.requests.get(requestId) : [...agent.requests.values()].find((r) => r.status === 'pending')
    if (!req) return
    const deviceId = `dev-${req.requestId.slice(0, 8)}`
    agent.devices.set(deviceId, { deviceId, name: req.name, role: 'member', pubkey: req.pubkey, revoked: false, addedAt: now(), lastSeenAt: now() })
    req.status = 'approved'
    req.deviceId = deviceId
  },
  deny(requestId?: string) {
    const req = requestId ? agent.requests.get(requestId) : [...agent.requests.values()].find((r) => r.status === 'pending')
    if (req) req.status = 'denied'
  },
  revoke(deviceId: string) {
    const d = agent.devices.get(deviceId)
    if (d) d.revoked = true
  },
  emit(type: string, data: Record<string, unknown>) {
    const frame = `event: ${type}\ndata: ${JSON.stringify({ id: `${type}-${Date.now()}`, at: now(), ...data })}\n\n`
    for (const s of agent.subscribers) s.push(frame)
  },
  endStreams() {
    for (const s of agent.subscribers) s.close()
    agent.subscribers.clear()
  },
})

export function resetAgent(): void {
  agent.endStreams()
  Object.assign(agent, fresh())
}

export const now = (): number => Math.floor(Date.now() / 1000)

/** An error reply the handlers throw: becomes `{"error": message}` with the status. */
export class Reply extends Error {
  readonly status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

const OWNER_ONLY = 'Only the owner phone can do this'
export const ownerOnly = (): Reply => new Reply(403, OWNER_ONLY)

async function sha256Hex(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)))
}

/** The agent's signature check (CONTRACT.md 3), with its messages and order. */
export async function verify(request: Request): Promise<MockDevice> {
  const h = request.headers
  const deviceId = h.get('X-Helm-Device') ?? ''
  const time = h.get('X-Helm-Time') ?? ''
  const nonce = h.get('X-Helm-Nonce') ?? ''
  const sig = h.get('X-Helm-Signature') ?? ''
  if (!deviceId || !/^\d+$/.test(time) || !/^[0-9a-f]{32}$/.test(nonce) || !sig) throw new Reply(401, 'missing signature')
  if (Math.abs(now() - Number(time)) > 60) throw new Reply(401, "clock skew, check the phone's time")
  const device = agent.devices.get(deviceId)
  if (!device) throw new Reply(401, 'unknown device')
  if (device.revoked) throw new Reply(401, 'revoked')
  if (!agent.trustAll) {
    const url = new URL(request.url)
    const body = new Uint8Array(await request.clone().arrayBuffer())
    const text = [request.method, url.pathname + url.search, time, nonce, await sha256Hex(body)].join('\n')
    let ok = false
    try {
      const key = await crypto.subtle.importKey('spki', fromBase64(device.pubkey), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
      ok = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, derToRaw(fromBase64(sig)), new TextEncoder().encode(text))
    } catch {
      ok = false
    }
    if (!ok) throw new Reply(401, 'bad signature')
  }
  if (agent.nonces.has(nonce)) throw new Reply(401, 'replayed request')
  agent.nonces.add(nonce)
  device.lastSeenAt = now()
  return device
}

/** Python `fingerprint()`: first 10 hex of SHA-256(DER), upper case, `XXXXX-XXXXX`. */
export async function fingerprintOf(pubkey: string): Promise<string> {
  const hex = (await sha256Hex(fromBase64(pubkey))).slice(0, 10).toUpperCase()
  return `${hex.slice(0, 5)}-${hex.slice(5)}`
}

/** Python `parse_pubkey`: base64 DER SubjectPublicKeyInfo of a P-256 key. */
export async function parsePubkey(b64: unknown): Promise<string> {
  if (typeof b64 !== 'string' || !b64) throw new Reply(400, 'Only P-256 device keys are accepted')
  try {
    await crypto.subtle.importKey('spki', fromBase64(b64), { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify'])
  } catch {
    throw new Reply(400, 'Only P-256 device keys are accepted')
  }
  return b64
}

export function newId(bytes = 12): string {
  return toHex(crypto.getRandomValues(new Uint8Array(bytes)))
}

export type { S as Schemas }
