// MSW handlers of the mock agent. Each typed route returns the body the generated schema declares for its 200/202
// answer, so a DTO change in agent-rs/openapi.json fails the typecheck here.
import { http, HttpResponse, type HttpHandler } from 'msw'
import type { paths } from '@/api/schema'
import * as D from './data'
import { agent, fingerprintOf, newId, now, ownerOnly, parsePubkey, Reply, verify, type MockDevice } from './agent'

type Method = 'get' | 'post' | 'put'
type JsonOf<R> = R extends { content: { 'application/json': infer T } } ? T : never
type Ok<P extends keyof paths, M extends Method> = paths[P][M] extends { responses: infer R }
  ? R extends { 200: infer A }
    ? JsonOf<A>
    : R extends { 202: infer B }
      ? JsonOf<B>
      : never
  : never

export interface Ctx {
  request: Request
  url: URL
  params: Record<string, string>
  body: Record<string, unknown>
  device: MockDevice
}

const json = (status: number, body: unknown): Response => HttpResponse.json(body as never, { status, headers: { 'Cache-Control': 'no-store' } })

/** Parses a JSON body like the agent: invalid JSON is a 400, a non-object counts as `{}` (LenientJson) or a 400. */
async function readBody(request: Request, strict: boolean): Promise<Record<string, unknown>> {
  const text = await request.clone().text()
  if (!text) return {}
  let data: unknown
  try {
    data = JSON.parse(text)
  } catch {
    throw new Reply(400, 'Expecting value: line 1 column 1 (char 0)')
  }
  if (data && typeof data === 'object' && !Array.isArray(data)) return data as Record<string, unknown>
  if (strict) throw new Reply(400, 'Send a JSON object')
  return {}
}

async function run(request: Request, params: Record<string, string>, opts: { owner?: boolean; public?: boolean }, fn: (c: Ctx) => unknown): Promise<Response> {
  const url = new URL(request.url)
  const key = `${request.method} ${url.pathname}`
  try {
    const device = opts.public ? ({} as MockDevice) : await verify(request)
    const body = request.method === 'GET' ? {} : await readBody(request, true)
    agent.calls.push(`${request.method} ${url.pathname}${url.search}`)
    if (request.method !== 'GET') agent.bodies.set(key, body)
    const failure = agent.failures.get(key)
    if (failure) {
      if (failure.times !== undefined && --failure.times <= 0) agent.failures.delete(key)
      return json(failure.status, { error: failure.error })
    }
    if (opts.owner && device.role !== 'owner') throw ownerOnly()
    const out = await fn({ request, url, params, body, device })
    if (out instanceof Response) return out
    return json(request.method === 'POST' && /^\/(vulns\/(run|fix-host|redeploy)|updates\/install)$/.test(url.pathname) ? 202 : 200, out)
  } catch (e) {
    if (e instanceof Reply) return json(e.status, { error: e.message })
    return json(500, { error: 'The agent hit an internal error, it was logged' })
  }
}

// Anchored at the page origin: a leading `*` would let `/host` also answer `/web/host`.
const ORIGIN = typeof location !== 'undefined' ? location.origin : 'http://localhost'
const pattern = (path: string): string => `${ORIGIN}${path.replace(/\{(\w+)\}/g, ':$1')}`

function route<P extends keyof paths, M extends Method>(method: M, path: P, fn: (c: Ctx) => Ok<P, M> | Promise<Ok<P, M>> | Response | Promise<Response>, opts: { owner?: boolean; public?: boolean } = {}): HttpHandler {
  return http[method](pattern(path), ({ request, params }) => run(request, params as Record<string, string>, opts, fn))
}

/** Untyped routes: the platform passthrough and the routes whose query the document does not list. */
function raw(method: Method, path: string, fn: (c: Ctx) => unknown, opts: { owner?: boolean } = {}): HttpHandler {
  return http[method](pattern(path), ({ request, params }) => run(request, params as Record<string, string>, opts, fn))
}

const isIp = (s: unknown): s is string => typeof s === 'string' && (/^(\d{1,3}\.){3}\d{1,3}$/.test(s) || (s.includes(':') && /^[0-9a-f:]+$/i.test(s)))

/** A text/event-stream answer that stays open until the agent closes it (or the client aborts). */
function stream(frames: string[], keepOpen: boolean): Response {
  const encoder = new TextEncoder()
  let sub: { push: (f: string) => void; close: () => void } | null = null
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const f of frames) controller.enqueue(encoder.encode(f))
      if (!keepOpen) {
        controller.close()
        return
      }
      sub = {
        push: (f) => {
          try {
            controller.enqueue(encoder.encode(f))
          } catch {
            agent.subscribers.delete(sub ?? { push: () => {}, close: () => {} })
          }
        },
        close: () => {
          try {
            controller.close()
          } catch {
            /* already closed */
          }
        },
      }
      agent.subscribers.add(sub)
    },
    cancel() {
      if (sub) agent.subscribers.delete(sub)
    },
  })
  return new HttpResponse(body, { status: 200, headers: { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store' } })
}

const firstOwner = () => [...agent.devices.values()].filter((d) => d.role === 'owner' && !d.revoked).sort((a, b) => a.addedAt - b.addedAt)[0]

const PROXY_OWNER = new Set(['application.update', 'compose.update', 'settings.cleanAll', 'application.saveEnvironment', 'compose.saveEnvironment', 'schedule.runManually'])

export const handlers: HttpHandler[] = [
  // Public
  route('get', '/health', () => ({ ok: true, version: '3.0.0', claimed: [...agent.devices.values()].some((d) => d.role === 'owner' && !d.revoked) }), { public: true }),
  route(
    'post',
    '/pair/claim',
    async ({ body }) => {
      if ([...agent.devices.values()].some((d) => d.role === 'owner' && !d.revoked)) throw new Reply(409, 'This server already has an owner. Ask them to approve this phone.')
      if (String(body.code ?? '').trim().toUpperCase() !== agent.code) throw new Reply(401, 'Wrong pairing code')
      const pubkey = await parsePubkey(body.publicKey)
      const deviceId = newId()
      const name = String(body.deviceName ?? '').trim().slice(0, 60) || 'Phone'
      agent.devices.set(deviceId, { deviceId, name, role: 'owner', pubkey, revoked: false, addedAt: now(), lastSeenAt: now() })
      return { deviceId, role: 'owner' }
    },
    { public: true },
  ),
  route(
    'post',
    '/pair/request',
    async ({ body }) => {
      if (![...agent.devices.values()].some((d) => d.role === 'owner' && !d.revoked)) throw new Reply(409, 'No owner yet. Use the pairing code from the server.')
      const pubkey = await parsePubkey(body.publicKey)
      if ([...agent.devices.values()].some((d) => d.pubkey === pubkey && !d.revoked)) throw new Reply(409, 'This phone is already paired')
      if ([...agent.requests.values()].some((r) => r.pubkey === pubkey && r.status === 'pending')) throw new Reply(409, 'This phone is already waiting for approval')
      const requestId = newId(16)
      const name = String(body.deviceName ?? '').trim().slice(0, 60) || 'Phone'
      agent.requests.set(requestId, { requestId, pubkey, name, status: 'pending', deviceId: null, polls: 0 })
      const fingerprint = await fingerprintOf(pubkey)
      agent.emit('system', { kind: 'pair_request', title: `${name} asks for root access`, titleFr: `${name} demande un accès root`, message: `Code ${fingerprint}` })
      return { requestId, fingerprint }
    },
    { public: true },
  ),
  route(
    'get',
    '/pair/status',
    ({ url }) => {
      const req = agent.requests.get(url.searchParams.get('requestId') ?? '')
      if (!req) throw new Reply(404, 'Unknown request')
      req.polls++
      if (req.status === 'pending' && agent.autoApproveAfter !== null && req.polls >= agent.autoApproveAfter) agent.approve(req.requestId)
      return { status: req.status, ...(req.deviceId ? { deviceId: req.deviceId } : {}) }
    },
    { public: true },
  ),

  // Overview
  route('get', '/capabilities', ({ device }) => ({ ...D.capabilities(), role: agent.devices.get(device.deviceId)?.role })),
  route('get', '/stats', () => D.stats()),
  route('get', '/host', () => D.host()),
  route('get', '/uptime', () => D.uptime()),
  route('get', '/incidents', () => D.incidents()),
  route('get', '/events/history', () => D.history()),
  route('get', '/events', () => stream([': keepalive\n\n'], true)),
  route('get', '/containers', () => D.containers()),
  route('get', '/containers/history', () => []),

  // Devices and activity (owner)
  route(
    'get',
    '/devices',
    () => ({
      devices: [...agent.devices.values()].filter((d) => !d.revoked).map((d) => ({ deviceId: d.deviceId, name: d.name, role: d.role, addedAt: d.addedAt, lastSeenAt: d.lastSeenAt, lastIp: '192.0.2.10', primary: d === firstOwner() })),
      pending: [...agent.requests.values()].filter((r) => r.status === 'pending').map((r) => ({ requestId: r.requestId, deviceName: r.name, ip: '198.51.100.8', requestedAt: now() - 30, fingerprint: 'AB12C-DE34F' })),
    }),
    { owner: true },
  ),
  route(
    'post',
    '/devices/{action}',
    ({ params, body, device }) => {
      const action = params.action
      if (action === 'approve' || action === 'deny') {
        const req = agent.requests.get(String(body.requestId ?? ''))
        if (!req || req.status !== 'pending') throw new Reply(404, 'That request expired or was already handled')
        if (action === 'approve') agent.approve(req.requestId)
        else agent.deny(req.requestId)
        return { ok: true }
      }
      if (action === 'rename' || action === 'promote' || action === 'demote') {
        const d = agent.devices.get(String(body.deviceId ?? ''))
        if (!d || d.revoked) throw new Reply(404, 'That phone is not paired')
        if (action === 'rename') d.name = String(body.name ?? '').trim().slice(0, 60)
        else if (action === 'demote' && d === firstOwner()) throw new Reply(400, 'The first owner cannot be removed or demoted')
        else d.role = action === 'promote' ? 'owner' : 'member'
        return { ok: true }
      }
      if (action === 'revoke') {
        if (body.deviceId === device.deviceId) throw new Reply(400, 'You cannot revoke this phone from itself')
        const d = agent.devices.get(String(body.deviceId ?? ''))
        if (!d || d.revoked) throw new Reply(404, 'That request expired or was already handled')
        d.revoked = true
        return { ok: true }
      }
      throw new Reply(404, 'Not found')
    },
    { owner: true },
  ),
  route('get', '/logins', () => D.logins(), { owner: true }),
  route('get', '/audit', () => D.audit(), { owner: true }),

  // Shield
  route('get', '/shield', () => {
    const s = D.shield()
    return { ...s, recent: s.recent.filter((b) => agent.bans.has(b.ip)).concat([...agent.bans].filter((ip) => !s.recent.some((b) => b.ip === ip)).map((ip) => ({ ip, jail: null, source: 'manual', reason: 'Banned by Pixel', reasonFr: 'Banni par Pixel', bannedAt: now(), evidence: [], until: now() + 86400, stalwartId: null, country: 'NL' }))), total: agent.bans.size }
  }),
  route('get', '/shield/ip/{ip}', ({ params }) => {
    const ip = decodeURIComponent(params.ip ?? '')
    if (!isIp(ip)) throw new Reply(400, `'${ip}' does not appear to be an IPv4 or IPv6 address`)
    return D.ipDetail(ip, agent.bans.has(ip), agent.allowed.has(ip))
  }),
  route(
    'post',
    '/shield/ban',
    ({ body }) => {
      if (!isIp(body.ip)) throw new Reply(400, 'Not an IP address')
      if (body.duration !== '24h' && body.duration !== 'permanent') throw new Reply(400, 'Choose 24h or permanent')
      if (body.duration === 'permanent' && body.confirmPermanent !== true) throw new Reply(400, 'A permanent ban needs a confirmation on the IP screen')
      agent.bans.add(body.ip)
      agent.allowed.delete(body.ip)
      agent.emit('ban', { ip: body.ip, source: 'manual', reason: 'Banned by Pixel', reasonFr: 'Banni par Pixel' })
      return { ip: body.ip, jails: ['manual'], firewall: true }
    },
    { owner: true },
  ),
  route(
    'post',
    '/shield/unban',
    ({ body }) => {
      if (!isIp(body.ip)) throw new Reply(400, 'Not an IP address')
      agent.bans.delete(body.ip)
      return { ip: body.ip, jails: [], firewall: false }
    },
    { owner: true },
  ),
  route(
    'post',
    '/shield/allow',
    ({ body }) => {
      if (!isIp(body.ip)) throw new Reply(400, 'Not an IP address')
      agent.allowed.add(body.ip)
      agent.bans.delete(body.ip)
      return { ip: body.ip, jails: [], firewall: false }
    },
    { owner: true },
  ),
  route('get', '/shield/panic', () => ({ active: (agent.panicUntil ?? 0) > now(), enforced: (agent.panicUntil ?? 0) > now(), until: (agent.panicUntil ?? 0) > now() ? agent.panicUntil : null })),
  route(
    'post',
    '/shield/panic',
    ({ body }) => {
      const minutes = body.minutes
      if (typeof minutes !== 'number' || !Number.isInteger(minutes) || minutes < 0 || minutes > 1440) throw new Reply(400, 'Choose between 0 and 1440 minutes')
      agent.panicUntil = minutes ? now() + minutes * 60 : null
      return { active: minutes > 0, enforced: minutes > 0, until: agent.panicUntil }
    },
    { owner: true },
  ),
  route(
    'post',
    '/shield/originlock',
    ({ body }) => {
      agent.originLock = body.enabled === true
      return { wanted: agent.originLock, active: agent.originLock }
    },
    { owner: true },
  ),
  route(
    'post',
    '/geo/lowtrust',
    ({ body }) => {
      agent.lowTrust = body.enabled === true
      return { wanted: agent.lowTrust, active: agent.lowTrust }
    },
    { owner: true },
  ),
  route('get', '/geo', () => D.geo(agent.blocked)),
  route(
    'post',
    '/geo/block',
    ({ body }) => {
      const countries = Array.isArray(body.countries) ? body.countries.map(String) : []
      if (countries.includes('FR')) throw new Reply(400, 'FR is your own country and stays allowed')
      agent.blocked = countries
      const g = D.geo(countries)
      return { ok: true, blockedCountries: countries, ranges: g.applied.ranges, applied: g.applied }
    },
    { owner: true },
  ),
  route('get', '/security', () => {
    const until = (agent.panicUntil ?? 0) > now() ? agent.panicUntil : null
    return D.security({ active: until !== null, enforced: until !== null, until }, agent.originLock, agent.lowTrust)
  }),
  route('get', '/security/live', () => D.attackers()),
  route('get', '/security/log', () => D.securityLog(), { owner: true }),
  route('get', '/probes', () => D.probes()),

  // Server health
  route('get', '/updates', () => D.updates(agent.autoReboot, agent.scheduledReboot)),
  route('post', '/updates/install', () => ({ started: true }), { owner: true }),
  route(
    'put',
    '/updates/settings',
    ({ body }) => {
      if (typeof body.autoReboot !== 'boolean') throw new Reply(400, 'Send autoReboot as true or false')
      agent.autoReboot = body.autoReboot
      return { autoReboot: agent.autoReboot }
    },
    { owner: true },
  ),
  route(
    'post',
    '/reboot/schedule',
    ({ body }) => {
      const at = body.at === 'now' ? now() + 60 : body.at === 'quiet' ? now() + 3600 * 6 : Number(body.at)
      if (!Number.isFinite(at) || at < now() + 60 || at > now() + 30 * 86400) throw new Reply(400, 'Choose a reboot time between 1 minute and 30 days from now')
      agent.scheduledReboot = at
      return { scheduledReboot: at }
    },
    { owner: true },
  ),
  route(
    'post',
    '/reboot/cancel',
    () => {
      if (!agent.scheduledReboot) throw new Reply(400, 'No reboot is scheduled')
      agent.scheduledReboot = null
      return { scheduledReboot: null }
    },
    { owner: true },
  ),
  route('get', '/certs', () => D.certs()),
  route('get', '/dns', () => D.dns()),
  route('get', '/mail', () => D.mail()),
  route('get', '/mail/activity', () => ({ logFound: false, accepted24h: 0, rejected24h: 0, attempts24h: 0, delivered24h: 0, outboundFailed24h: 0, authBans24h: 0, authFailures24h: 0, topRejections: [], recentRejections: [], recentFailures: [] })),
  route('get', '/web', () => D.web()),
  route('get', '/web/host', ({ url }) => {
    const name = (url.searchParams.get('name') ?? '').toLowerCase()
    if (!/^[a-z0-9.-]{1,253}$/.test(name)) throw new Reply(400, 'Bad host name')
    const site = D.web().find((s) => s.host === name)
    if (!site) throw new Reply(404, 'Not found')
    return { ...site, slowestPaths: [{ path: '/search', count: 40, avgMs: 900 }] }
  }),
  route('get', '/secrets/findings', () => D.secretFindings(), { owner: true }),
  route('get', '/logwatch', () => D.logwatch(agent.logwatch.enabled, agent.logwatch.burst)),
  route(
    'put',
    '/logwatch/settings',
    ({ body }) => {
      if (typeof body.enabled !== 'boolean' || typeof body.burst !== 'number') throw new Reply(400, 'Send burst as a number and enabled as true or false')
      agent.logwatch = { enabled: body.enabled, burst: body.burst }
      return { ...agent.logwatch }
    },
    { owner: true },
  ),
  route('get', '/schedules', () => D.schedules()),
  route('get', '/watchdog', () => D.watchdog()),
  raw('get', '/watchdog/diff', () => D.diff(), { owner: true }),
  route('get', '/disk/preview', () => D.diskPreview()),
  route(
    'post',
    '/disk/clean',
    ({ body }) => {
      if (!Array.isArray(body.items) || !body.items.length) throw new Reply(400, 'Choose what to clean')
      return { freedBytes: 5_200_000_000 }
    },
    { owner: true },
  ),
  route('get', '/vulns', () => D.vulns()),
  route('post', '/vulns/run', () => ({ started: true }), { owner: true }),
  route('post', '/vulns/fix-host', () => ({ started: true, packages: ['openssl'], message: 'Installing 1 package', messageFr: 'Installation de 1 paquet' }), { owner: true }),

  // Services
  route('get', '/notes', () => [...agent.notes].map(([serviceId, text]) => ({ serviceId, text, author: 'Pixel', at: now() - 86400 }))),
  route(
    'post',
    '/notes',
    ({ body }) => {
      if (typeof body.serviceId !== 'string' || typeof body.text !== 'string') throw new Reply(400, 'Send serviceId and text')
      if (body.text) agent.notes.set(body.serviceId, body.text)
      else agent.notes.delete(body.serviceId)
      return { ok: true }
    },
    { owner: true },
  ),
  route('get', '/env/history', () => D.envHistory(), { owner: true }),
  route(
    'get',
    '/env/diff',
    ({ url }) => {
      if (!url.searchParams.get('a') || !url.searchParams.get('b')) throw new Reply(400, 'Missing version')
      return D.envDiff()
    },
    { owner: true },
  ),
  raw('get', '/db/:container', ({ params }) => D.dbInfo(params.container ?? ''), { owner: true }),
  route(
    'post',
    '/db/{container}/query',
    ({ body }) => {
      const sql = typeof body.sql === 'string' ? body.sql : ''
      if (!sql.trim() || sql.length > 4000) throw new Reply(400, 'Write one query, under 4000 characters')
      if (!/^\s*(select|with|show|explain|table|values)\b/i.test(sql)) throw new Reply(400, 'Only one read-only query: SELECT, WITH, SHOW, EXPLAIN, TABLE or VALUES')
      return D.sqlResult()
    },
    { owner: true },
  ),
  raw('get', '/logs/container/:name', ({ params }) =>
    stream(
      [`event: line\ndata: ${JSON.stringify({ t: '2025-11-24T10:00:00Z', line: `${params.name} listening on :3000` })}\n\n`, `event: line\ndata: ${JSON.stringify({ t: '2025-11-24T10:00:01Z', line: 'GET / 200 12ms' })}\n\n`],
      false,
    ),
  ),
  raw('get', '/logs/deployment', () =>
    stream(
      [
        `event: line\ndata: ${JSON.stringify({ t: '2025-11-24T10:00:00Z', line: 'Cloning karma@main' })}\n\n`,
        `event: line\ndata: ${JSON.stringify({ t: '2025-11-24T10:00:05Z', line: 'Build done' })}\n\n`,
        'event: end\ndata: {}\n\n',
      ],
      false,
    ),
  ),

  // Dokploy passthrough
  raw('get', '/dokploy/:procedure', ({ params, device }) => {
    const p = params.procedure ?? ''
    if (PROXY_OWNER.has(p) && device.role !== 'owner') throw ownerOnly()
    switch (p) {
      case 'project.all':
        return D.dokployProjects()
      case 'application.one':
        return D.dokployApp(agent.appStatus)
      case 'compose.one':
        return { ...D.dokployApp('error'), name: 'iris', appName: 'iris-web', composeStatus: 'error' }
      case 'postgres.one':
        return { name: 'karma-db', appName: 'karma-db', applicationStatus: 'done', databaseName: 'karma', databaseUser: 'karma', backups: [] }
      case 'deployment.all':
      case 'deployment.allByCompose':
      case 'deployment.allCentralized':
        return D.dokployDeployments()
      case 'docker.getContainers':
        return [{ containerId: 'c1', name: 'karma-web-1' }]
      default:
        throw new Reply(403, 'This Dokploy action is not allowed from the app')
    }
  }),
  raw('post', '/dokploy/:procedure', ({ params, device }) => {
    const p = params.procedure ?? ''
    if (PROXY_OWNER.has(p) && device.role !== 'owner') throw ownerOnly()
    if (p.endsWith('.redeploy') || p.endsWith('.deploy')) agent.appStatus = 'running'
    if (p.endsWith('.stop')) agent.appStatus = 'idle'
    if (p.endsWith('.start')) agent.appStatus = 'done'
    return true
  }),
]
