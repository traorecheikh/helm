// Fixtures of the mock agent, typed by the generated schema so a contract change breaks the build here first.
import type { components } from '@/api/schema'

type S = components['schemas']

export const NOW = 1_764_000_000 // fixed "now" of the fixtures (unix seconds); tests freeze Date to it when needed

export const stats = (): S['Stats'] => ({
  cpuPercent: 12.5,
  cpuCount: 4,
  memUsedBytes: 3_200_000_000,
  memTotalBytes: 8_000_000_000,
  diskUsedBytes: 41_000_000_000,
  diskTotalBytes: 80_000_000_000,
  uptimeSeconds: 864_000,
  hostname: 'orv-1',
  memHistory: [0, 1, 2, 3, 4, 5].map((i) => ({ t: NOW - (5 - i) * 900, usedPercent: 38 + i })),
  diskHistory: [0, 1, 2].map((i) => ({ t: NOW - (2 - i) * 86400, usedBytes: 40_000_000_000 + i * 500_000_000 })),
  diskFullInDays: 74,
})

export const host = (): S['Host'] => ({
  load: [0.42, 0.38, 0.3],
  netRxBytesPerSec: 120_000,
  netTxBytesPerSec: 80_000,
  topProcesses: [
    { name: 'dockerd', cpuPercent: 3.1, memBytes: 210_000_000 },
    { name: 'postgres', cpuPercent: 1.2, memBytes: 480_000_000 },
  ],
  pendingUpdates: 3,
  securityUpdates: 1,
  rebootRequired: false,
  failedSshLogins24h: 17,
  dockerDisk: { images: 6_000_000_000, containers: 300_000_000, volumes: 2_000_000_000, buildCache: 1_200_000_000 },
})

export const capabilities = (): S['Capabilities'] => ({
  platform: 'dokploy',
  dokploy: true,
  coolify: false,
  docker: true,
  fail2ban: true,
  crowdsec: false,
  traefik: true,
  stalwart: false,
  ssh: true,
  version: '3.0.0',
})

const days = (n: number, bad?: number): S['UptimeDay'][] =>
  Array.from({ length: n }, (_, i) => ({ date: `2025-10-${String((i % 28) + 1).padStart(2, '0')}-${i}`, upPercent: i === bad ? 97.5 : 100, downMinutes: i === bad ? 36 : 0 }))

export const uptime = (): S['Uptime'] => ({
  since: Math.floor(Date.UTC(2025, 8, 26) / 1000),
  services: [
    { name: 'karma', kind: 'http', target: 'https://karma.example.com', current: 'up', uptimePercent: 99.96, days: days(60, 41), incidents: [{ start: NOW - 86400 * 19, end: NOW - 86400 * 19 + 2160, reason: 'HTTP 502' }], latencyMs: 182 },
    { name: 'iris', kind: 'http', target: 'https://iris.example.com', current: 'up', uptimePercent: 100, days: days(60), incidents: [], latencyMs: 95 },
  ],
})

export const incidents = (): S['Incident'][] => [
  {
    id: 'inc-1',
    start: NOW - 86400 * 2,
    end: NOW - 86400 * 2 + 360,
    durationSec: 360,
    services: ['karma'],
    cause: 'container_died',
    timeline: [
      { at: NOW - 86400 * 2, kind: 'service_down', title: 'karma went down', titleFr: 'karma est tombé' },
      { at: NOW - 86400 * 2 + 360, kind: 'service_up', title: 'karma is back', titleFr: 'karma est revenu' },
    ],
  },
]

export const history = (): S['EventDoc'][] => [
  { type: 'ban', id: 'ban-1', at: NOW - 120, kind: 'ban', title: 'Banned 203.0.113.7', titleFr: 'Banni 203.0.113.7', message: 'SSH brute force', messageFr: 'Force brute SSH' },
  { type: 'system', id: 'sys-1', at: NOW - 3600, kind: 'service_up', title: 'karma is back', titleFr: 'karma est revenu', message: 'After 6 min', messageFr: 'Après 6 min', service: 'karma' },
]

export const containers = (): S['Container'][] => [
  { name: 'karma-web-1', service: 'karma', image: 'karma:latest', state: 'running', health: 'healthy', cpuPercent: 2.5, memBytes: 300_000_000, memLimitBytes: 1_000_000_000, netRxBytes: 1_000_000, netTxBytes: 2_000_000, restarts: 0, startedAt: '2025-11-20T10:00:00Z', appName: 'karma-web', history: [] },
  { name: 'karma-db-1', service: 'karma-db', image: 'postgres:16', state: 'running', health: null, cpuPercent: 0.8, memBytes: 150_000_000, memLimitBytes: 0, netRxBytes: 500_000, netTxBytes: 400_000, restarts: 2, startedAt: '2025-11-20T10:00:00Z', appName: 'karma-db', history: [] },
  { name: 'iris-web-1', service: 'iris', image: 'iris:1.4', state: 'exited', health: null, cpuPercent: 0, memBytes: 0, memLimitBytes: 0, netRxBytes: 0, netTxBytes: 0, restarts: 0, startedAt: null, appName: 'iris-web', history: [] },
]

export const shield = (): S['Shield'] => ({
  total: 41,
  bySource: { ssh: 30, web: 9, mail: 0, manual: 2 },
  recent: [
    { ip: '203.0.113.7', jail: 'sshd', source: 'ssh', reason: 'SSH brute force', reasonFr: 'Force brute SSH', bannedAt: NOW - 120, evidence: ['Failed password for root'], until: NOW + 86000, stalwartId: null, country: 'NL' },
    { ip: '198.51.100.23', jail: null, source: 'web', reason: 'Probing for .env', reasonFr: 'Recherche de .env', bannedAt: NOW - 5000, evidence: ['GET /.env 404'], until: null, stalwartId: null, country: 'US' },
  ],
  allowed: [{ label: 'Your phone', detail: '192.0.2.10' }],
})

export const attackers = (): S['Attacker'][] => [
  { ip: '192.0.2.99', hits: 54, statuses: { '404': 50, '200': 4 }, host: 'karma.example.com', country: 'CN', agent: 'curl/8', lastSeen: NOW - 30, probes: 12, denied: 0, topPaths: [{ path: '/wp-login.php', count: 30 }], banned: false, flags: ['probe'], probablyYou: false },
]

export const ipDetail = (ip: string, banned: boolean, allowed: boolean): S['IpDetail'] => ({
  ip,
  country: 'NL',
  banned,
  allowed,
  probablyYou: false,
  webRequests: ['GET /wp-login.php 404'],
  webRequestCount: 1,
  sshLines: ['Failed password for root from ' + ip],
  evidence: ['Failed password for root'],
  source: banned ? 'ssh' : null,
  reason: banned ? 'SSH brute force' : null,
  reasonFr: banned ? 'Force brute SSH' : null,
  bannedAt: banned ? NOW - 120 : null,
})

export const geo = (blocked: string[]): S['Geo'] => ({
  countries: [
    { code: 'CN', name: 'China', continent: 'Asia', bans: 20, attempts24h: 300, blocked: blocked.includes('CN'), protected: false },
    { code: 'US', name: 'United States', continent: 'North America', bans: 9, attempts24h: 80, blocked: blocked.includes('US'), protected: false },
    { code: 'FR', name: 'France', continent: 'Europe', bans: 0, attempts24h: 2, blocked: false, protected: true },
  ],
  continents: [
    { name: 'Asia', blocked: false, countries: 48, bans: 20 },
    { name: 'Europe', blocked: false, countries: 44, bans: 2 },
  ],
  recent: [{ ip: '203.0.113.7', country: 'NL', source: 'ssh', at: NOW - 120 }],
  blockedCountries: blocked,
  totalBans: 41,
  alwaysAllowed: ['FR'],
  zonesLoaded: true,
  applied: { active: blocked.length > 0, ranges: blocked.length * 1000, requested: blocked.length, ipv6: true, openPorts: [80, 443] },
  yourCountry: 'FR',
})

export const security = (panic: S['PanicState'], originLock: boolean, lowTrust: boolean): S['Security'] => ({
  geo: { active: false, ranges: 0, requested: 0, ipv6: true, openPorts: [80, 443] },
  lowTrust: { wanted: lowTrust, active: lowTrust, unproxied: [] },
  panic,
  originLock: { wanted: originLock, active: originLock, unproxied: [] },
  sshLock: { active: true, entries: 2 },
  agentPort: { allowed: ['192.0.2.10'], active: true },
  fail2ban: { jails: [{ name: 'sshd', banned: 3, totalBanned: 30, failing: 1, ips: ['203.0.113.7'] }] },
  crowdsec: { installed: false },
  exposure: { ports: [{ port: 22, portEnd: 22, proto: 'tcp', bind: '0.0.0.0', owner: 'sshd', via: 'host', restricted: true }] },
  accessLog: '/var/log/traefik/access.log',
})

export const securityLog = (): S['SecurityEvent'][] => [{ at: NOW - 200, source: 'ssh', ip: '203.0.113.7', country: 'NL', what: 'banned', count: 1, by: null }]

export const updates = (autoReboot: boolean, scheduledReboot: number | null): S['Updates'] => ({
  pending: [
    { name: 'openssl', from: '3.0.15-1', to: '3.0.16-1', group: 'security' },
    { name: 'curl', from: '7.88.1-10', to: '7.88.1-11', group: 'other' },
  ],
  held: [],
  rebootReason: '',
  rebootReasonFr: '',
  runningKernel: '6.1.0-28-amd64',
  unattended: { installed: true, enabled: true, lastRun: NOW - 40000, upgraded: ['tzdata'], keptBack: [] },
  kernelPending: false,
  microcodePending: false,
  autoReboot,
  nextReboot: null,
  scheduledReboot,
  rebootPlan: null,
  rebootInProgress: false,
  lastReboot: null,
  skippedReasons: [],
  quietSlot: '04:00',
  quietHour: 4,
  learning: false,
  learningDays: 14,
  trafficByHour: Array.from({ length: 24 }, (_, h) => (h > 7 ? 40 : 3)),
  allByHour: Array.from({ length: 24 }, (_, h) => (h > 7 ? 60 : 5)),
  rebootRequired: false,
  requiredSince: null,
  postponements: 0,
  deadline: null,
  final: false,
})

export const vulns = (): S['Vulns'] => ({
  at: NOW - 7200,
  trigger: 'daily',
  targets: [
    {
      kind: 'image',
      target: 'karma:latest',
      service: { platform: 'dokploy', kind: 'application', id: 'app-karma', name: 'karma' },
      counts: { critical: 1, high: 2 },
      fixable: { critical: 1, high: 1 },
      findings: [{ id: 'CVE-2025-0001', package: 'openssl', installed: '3.0.15', fixed: '3.0.16', severity: 'CRITICAL', fixable: true }],
    },
  ],
  counts: { critical: 1, high: 2 },
  fixable: { critical: 1, high: 1 },
  history: [],
  installed: true,
  running: false,
  autofixOff: false,
  autofix: [],
})

export const certs = (): S['Cert'][] => [
  { domain: 'karma.example.com', sans: [], issuer: "Let's Encrypt", notAfter: NOW + 86400 * 5, daysLeft: 5, routed: true, autoRenew: true, renewsInDays: 0 },
  { domain: 'iris.example.com', sans: [], issuer: "Let's Encrypt", notAfter: NOW + 86400 * 60, daysLeft: 60, routed: true, autoRenew: true, renewsInDays: 30 },
]

export const dns = (): S['DnsRow'][] => [
  { host: 'karma.example.com', a: ['192.0.2.1'], aaaa: [], status: 'ok', serverIp: '192.0.2.1' },
  { host: 'iris.example.com', a: ['192.0.2.50'], aaaa: [], status: 'elsewhere', serverIp: '192.0.2.1' },
]

export const probes = (): S['Probes'] => ({
  total: 140,
  exposedCount: 1,
  categories: [
    {
      id: 'wordpress',
      nameEn: 'WordPress logins',
      nameFr: 'Connexions WordPress',
      hits: 90,
      ips: 12,
      topPaths: [{ path: '/wp-login.php', hits: 70, statuses: { '404': 70 } }],
      topCountries: [{ code: 'CN', hits: 50 }],
      exposed: [],
    },
    {
      id: 'env',
      nameEn: 'Secret files (.env)',
      nameFr: 'Fichiers secrets (.env)',
      hits: 50,
      ips: 7,
      topPaths: [{ path: '/.env', hits: 45, statuses: { '404': 44, '200': 1 } }],
      topCountries: [{ code: 'US', hits: 30 }],
      exposed: [{ host: 'iris.example.com', path: '/.env', status: 200, bytes: 512, lastAt: NOW - 7200 }],
    },
  ],
})

export const envHistory = (): S['EnvChange'][] => [
  { at: NOW - 3600, sha: 'b2c3d4e5f6a7', prevSha: 'a1b2c3d4e5f6', changedKeys: ['DATABASE_URL', 'SENTRY_DSN'] },
  { at: NOW - 86400 * 3, sha: 'a1b2c3d4e5f6', prevSha: '', changedKeys: [] },
]

export const envDiff = (): S['EnvDiffRow'][] => [
  { key: 'DATABASE_URL', type: 'changed', old: 'post••••', new: 'post••••' },
  { key: 'SENTRY_DSN', type: 'added', old: null, new: 'http••••' },
  { key: 'NODE_ENV', type: 'same', old: 'prod••••', new: 'prod••••' },
]

export const web = (): S['Site'][] => [
  { host: 'karma.example.com', requests: 12000, requestsPerMin: [5, 8, 12, 9], errors5xx: 12, errorRate: 0.1, p50Ms: 40, p95Ms: 320, uniqueVisitors: 800, topPaths: [{ path: '/', count: 5000 }], slowestPaths: [], countries: [{ code: 'FR', count: 600 }] },
]

export const mail = (): S['MailHealth'] => ({ queue: null, domains: [] })

export const diskPreview = (): S['DiskPreview'] => ({
  items: [
    { id: 'images', count: 12, bytes: 4_000_000_000 },
    { id: 'buildCache', count: 30, bytes: 1_200_000_000 },
  ],
  totalBytes: 5_200_000_000,
})

export const watchdog = (): S['WatchedFile'][] => [
  { path: '/etc/docker/daemon.json', changes: [{ at: NOW - 86400, sha: 'b2', prevSha: 'a1', added: 1, removed: 1 }] },
]

export const diff = (): S['DiffLine'][] => [
  { type: 'same', text: '{', oldLine: 1, newLine: 1 },
  { type: 'del', text: '  "log-driver": "json-file"', oldLine: 2, newLine: null },
  { type: 'add', text: '  "log-driver": "local"', oldLine: null, newLine: 2 },
  { type: 'same', text: '}', oldLine: 3, newLine: 3 },
]

export const schedules = (): S['Schedule'][] => [{ serviceKind: 'application', serviceId: 'app-karma', serviceName: 'karma', projectName: 'Karma' }]

export const secretFindings = (): S['SecretFinding'][] => [{ container: 'iris-web-1', pattern: 'AWS access key', sample: 'AKIA****', firstSeen: NOW - 9000, lastSeen: NOW - 100, count: 3 }]

export const logwatch = (enabled: boolean, burst: number): S['Logwatch'] => ({ settings: { enabled, burst }, detections: [] })

export const audit = (): S['AuditRow'][] => [
  { at: NOW - 60, deviceName: 'Pixel', action: 'manual_ban', detail: '203.0.113.7', ip: '192.0.2.10' },
  { at: NOW - 600, deviceName: '-', action: 'auth_failed', detail: 'bad signature', ip: '198.51.100.4' },
]

export const logins = (): S['Login'][] => [{ at: NOW - 3000, kind: 'ssh', user: 'root', method: 'publickey', ip: '192.0.2.10', count: 1, firstAt: NOW - 3000, country: 'FR' }]

export const notes = (): S['Note'][] => [{ serviceId: 'app-karma', text: 'Restart after 3 a.m. backup', author: 'Pixel', at: NOW - 86400 }]

export const dbInfo = (container: string): S['DbInfo'] => ({
  container,
  database: 'karma',
  databases: [{ name: 'karma', sizeBytes: 50_000_000 }],
  sizeBytes: 50_000_000,
  activeConnections: 3,
  maxConnections: 100,
  version: '16.4',
  largestTables: [{ name: 'users', bytes: 20_000_000, rows: 1200 }],
})

export const sqlResult = (): S['SqlResult'] => ({ columns: ['id', 'email'], rows: [['1', 'a@example.com'], ['2', 'b@example.com']], truncated: false, summary: '2 rows' })

// Dokploy passthrough answers (the platform's own JSON, not in the agent's OpenAPI document).
export const dokployProjects = () => [
  {
    projectId: 'p-karma',
    name: 'Karma',
    description: 'The main app',
    environments: [
      {
        name: 'production',
        applications: [{ applicationId: 'app-karma', name: 'karma', appName: 'karma-web', description: null, applicationStatus: 'done' }],
        compose: [{ composeId: 'cmp-iris', name: 'iris', appName: 'iris-web', description: null, composeStatus: 'error' }],
        postgres: [{ postgresId: 'pg-karma', name: 'karma-db', appName: 'karma-db', description: null, applicationStatus: 'done' }],
        redis: [],
        mysql: [],
        mariadb: [],
        mongo: [],
      },
    ],
  },
]

export const dokployApp = (status: string) => ({
  name: 'karma',
  appName: 'karma-web',
  applicationStatus: status,
  repository: 'karma',
  branch: 'main',
  sourceType: 'github',
  replicas: 1,
  memoryLimit: null,
  cpuLimit: null,
  backups: [],
})

export const dokployDeployments = () => [
  { deploymentId: 'dep-2', title: 'Fix login', description: 'abc1234', status: 'done', logPath: '/etc/dokploy/logs/karma/dep-2.log', applicationId: 'app-karma', createdAt: '2025-11-24T10:00:00Z', finishedAt: '2025-11-24T10:02:00Z' },
  { deploymentId: 'dep-1', title: 'Add search', description: 'def5678', status: 'error', logPath: '/etc/dokploy/logs/karma/dep-1.log', applicationId: 'app-karma', createdAt: '2025-11-23T10:00:00Z', finishedAt: '2025-11-23T10:01:00Z', errorMessage: 'Build failed' },
]
