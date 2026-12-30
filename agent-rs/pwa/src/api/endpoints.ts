// Every agent call the app makes, typed by the generated schema. A few routes take query parameters the OpenAPI
// document does not declare yet (events/history?limit, watchdog/diff?path&a&b, db/{c}?database): those go through
// rawJson with the generated response type (listed as core requests).
import { api, call, qs, rawJson, type Schemas } from './client'

export type S = Schemas

export const agent = {
  health: () => call(api.GET('/health')),
  capabilities: () => call(api.GET('/capabilities')),
  stats: () => call(api.GET('/stats')),
  host: () => call(api.GET('/host')),
  uptime: (days = 60) => call(api.GET('/uptime', { params: { query: { days } } })),
  incidents: (days = 30) => call(api.GET('/incidents', { params: { query: { days } } })),
  history: (limit = 100) => rawJson<S['EventDoc'][]>('GET', `/events/history${qs({ limit })}`),
  containers: () => call(api.GET('/containers')),
  containerHistory: (name: string, hours = 24) => call(api.GET('/containers/history', { params: { query: { name, hours: String(hours) } } })),

  // Pairing (public)
  claim: (body: { code: string; publicKey: string; deviceName: string }) => call(api.POST('/pair/claim', { body })),
  request: (body: { publicKey: string; deviceName: string }) => call(api.POST('/pair/request', { body })),
  pairStatus: (requestId: string) => call(api.GET('/pair/status', { params: { query: { requestId } } })),

  // Devices (owner)
  devices: () => call(api.GET('/devices')),
  deviceAction: (action: 'approve' | 'deny' | 'revoke' | 'rename' | 'promote' | 'demote', body: { requestId?: string; deviceId?: string; name?: string }) =>
    call(api.POST('/devices/{action}', { params: { path: { action } }, body })),
  logins: () => call(api.GET('/logins')),
  audit: (limit = 100) => call(api.GET('/audit', { params: { query: { limit } } })),

  // Shield
  shield: () => call(api.GET('/shield')),
  ip: (ip: string) => call(api.GET('/shield/ip/{ip}', { params: { path: { ip } } })),
  ban: (body: { ip: string; duration: '24h' | 'permanent'; confirmOwnNetwork?: boolean; confirmPermanent?: boolean }) => call(api.POST('/shield/ban', { body })),
  unban: (ip: string) => call(api.POST('/shield/unban', { body: { ip } })),
  allow: (ip: string) => call(api.POST('/shield/allow', { body: { ip } })),
  panic: () => call(api.GET('/shield/panic')),
  setPanic: (minutes: number) => call(api.POST('/shield/panic', { body: { minutes } })),
  originLock: (enabled: boolean) => call(api.POST('/shield/originlock', { body: { enabled } })),
  lowTrust: (enabled: boolean) => call(api.POST('/geo/lowtrust', { body: { enabled } })),
  geo: () => call(api.GET('/geo')),
  geoBlock: (countries: string[], continents: string[]) => call(api.POST('/geo/block', { body: { countries, continents } })),
  security: () => call(api.GET('/security')),
  live: () => call(api.GET('/security/live')),
  probes: (days = 7) => call(api.GET('/probes', { params: { query: { days } } })),
  securityLog: () => call(api.GET('/security/log')),

  // Server health
  updates: () => call(api.GET('/updates')),
  installUpdates: () => call(api.POST('/updates/install')),
  setAutoReboot: (autoReboot: boolean) => call(api.PUT('/updates/settings', { body: { autoReboot } })),
  scheduleReboot: (at: 'quiet' | 'now' | number) => call(api.POST('/reboot/schedule', { body: { at } })),
  cancelReboot: (confirm?: string) => call(api.POST('/reboot/cancel', { body: confirm ? { confirm } : {} })),
  certs: () => call(api.GET('/certs')),
  dns: () => call(api.GET('/dns')),
  mail: () => call(api.GET('/mail')),
  mailActivity: () => call(api.GET('/mail/activity')),
  web: () => call(api.GET('/web')),
  webHost: (name: string) => call(api.GET('/web/host', { params: { query: { name } } })),
  secrets: () => call(api.GET('/secrets/findings')),
  logwatch: () => call(api.GET('/logwatch')),
  setLogwatch: (body: { burst: number; enabled: boolean }) => call(api.PUT('/logwatch/settings', { body })),
  schedules: () => call(api.GET('/schedules')),
  watchdog: () => call(api.GET('/watchdog')),
  watchdogDiff: (path: string, a: string, b: string) => rawJson<S['DiffLine'][]>('GET', `/watchdog/diff${qs({ path, a, b })}`),
  diskPreview: () => call(api.GET('/disk/preview')),
  diskClean: (items: string[]) => call(api.POST('/disk/clean', { body: { items } })),
  vulns: () => call(api.GET('/vulns')),
  vulnsRun: () => call(api.POST('/vulns/run')),
  vulnsFixHost: () => call(api.POST('/vulns/fix-host')),
  vulnsRedeploy: (target: string) => call(api.POST('/vulns/redeploy', { body: { target } })),
  vulnsAutofix: (body: { platform: string; kind: string; id: string; enabled: boolean; allowStateful?: boolean }) => call(api.PUT('/vulns/autofix', { body })),

  // Services
  notes: () => call(api.GET('/notes')),
  setNote: (serviceId: string, text: string) => call(api.POST('/notes', { body: { serviceId, text } })),
  envHistory: (kind: string, id: string) => call(api.GET('/env/history', { params: { query: { kind, id } } })),
  /** Values stay masked: revealing them is audited on the agent and the PWA never asks for it. */
  envDiff: (kind: string, id: string, a: string, b: string) => call(api.GET('/env/diff', { params: { query: { kind, id, a, b } } })),
  dbInfo: (container: string, database?: string) => rawJson<S['DbInfo']>('GET', `/db/${encodeURIComponent(container)}${qs({ database })}`),
  dbQuery: (container: string, sql: string, database?: string) =>
    call(api.POST('/db/{container}/query', { params: { path: { container } }, body: { sql, database: database ?? null } })),
}
