// Apps live on Dokploy or Coolify, reached through the agent's passthrough (/dokploy/<procedure>, /coolify/<path>).
// Their answers are not in the agent's OpenAPI document (they are the platform's own), so this file holds the few
// fields the app reads, mapped to one shape, like the Android `Platform` interface (data/CoolifyApi.kt).
import { qs, rawJson } from './client'

export type PlatformId = 'dokploy' | 'coolify' | 'none'
export type Kind = 'application' | 'compose' | 'postgres' | 'redis' | 'mysql' | 'mariadb' | 'mongo'
export const KINDS: Kind[] = ['application', 'compose', 'postgres', 'redis', 'mysql', 'mariadb', 'mongo']
export const isDb = (k: Kind): boolean => k !== 'application' && k !== 'compose'
export const isKind = (k: string): k is Kind => (KINDS as string[]).includes(k)

/** Dokploy words: done (running fine), running (in progress), error, idle (stopped). */
export type Status = 'done' | 'running' | 'error' | 'idle'

export interface Svc {
  name: string
  appName: string | null
  description: string | null
  kind: Kind
  id: string
  status: Status
}

export interface Env {
  name: string | null
  services: Svc[]
}

export interface Project {
  id: string
  name: string
  description: string | null
  envs: Env[]
}

export interface Backup {
  backupId: string
  schedule: string | null
  database: string | null
}

export interface Detail {
  name: string
  appName: string | null
  status: Status
  env: string | null
  repository: string | null
  branch: string | null
  dockerImage: string | null
  sourceType: string | null
  replicas: number | null
  memoryLimit: string | null
  cpuLimit: string | null
  databaseName: string | null
  databaseUser: string | null
  backups: Backup[]
}

export interface Deployment {
  deploymentId: string
  title: string | null
  description: string | null
  status: string | null
  logPath: string | null
  kind: Kind
  serviceId: string
  createdAt: string | null
  finishedAt: string | null
  errorMessage: string | null
  /** Coolify keeps the log in the deployment itself. */
  log: string[] | null
}

export type Action = 'deploy' | 'redeploy' | 'start' | 'stop'

export interface Platform {
  projects(): Promise<Project[]>
  one(kind: Kind, id: string): Promise<Detail>
  deployments(kind: Kind, id: string): Promise<Deployment[]>
  act(kind: Kind, id: string, action: Action): Promise<void>
  /** Restart in place; Dokploy restarts the service's containers, Coolify has a restart action. */
  restart(kind: Kind, id: string, appName: string | null): Promise<void>
  cancelDeploy(kind: Kind, id: string): Promise<void>
}

type Raw = Record<string, unknown>
const str = (v: unknown): string | null => (typeof v === 'string' ? v : typeof v === 'number' ? String(v) : null)
const num = (v: unknown): number | null => (typeof v === 'number' ? v : typeof v === 'string' && v.trim() && !Number.isNaN(Number(v)) ? Number(v) : null)
const arr = (v: unknown): Raw[] => (Array.isArray(v) ? (v.filter((x) => x && typeof x === 'object') as Raw[]) : [])

export function dokployStatus(raw: unknown): Status {
  const s = str(raw)
  return s === 'done' || s === 'running' || s === 'error' || s === 'idle' ? s : 'idle'
}

const DOKPLOY_LISTS: [string, Kind][] = [
  ['applications', 'application'],
  ['compose', 'compose'],
  ['postgres', 'postgres'],
  ['redis', 'redis'],
  ['mysql', 'mysql'],
  ['mariadb', 'mariadb'],
  ['mongo', 'mongo'],
]

function dokploySvc(r: Raw, kind: Kind): Svc {
  return {
    name: str(r.name) ?? '',
    appName: str(r.appName),
    description: str(r.description),
    kind,
    id: str(r[`${kind}Id`]) ?? '',
    status: dokployStatus(r.applicationStatus ?? r.composeStatus),
  }
}

/** `project.all`: projects with environments (Dokploy 0.2x), or the older flat lists on the project. */
export function dokployProjects(raw: unknown): Project[] {
  return arr(raw).map((p) => {
    const envs = arr(p.environments).length ? arr(p.environments) : [p]
    return {
      id: str(p.projectId) ?? '',
      name: str(p.name) ?? '',
      description: str(p.description),
      envs: envs.map((e) => ({
        name: p.environments ? str(e.name) : null,
        services: DOKPLOY_LISTS.flatMap(([key, kind]) => arr(e[key]).map((r) => dokploySvc(r, kind))),
      })),
    }
  })
}

export function dokployDetail(r: Raw): Detail {
  return {
    name: str(r.name) ?? '',
    appName: str(r.appName),
    status: dokployStatus(r.applicationStatus ?? r.composeStatus),
    env: str(r.env),
    repository: str(r.repository) ?? str(r.customGitUrl),
    branch: str(r.branch),
    dockerImage: str(r.dockerImage),
    sourceType: str(r.sourceType),
    replicas: num(r.replicas),
    memoryLimit: str(r.memoryLimit),
    cpuLimit: str(r.cpuLimit),
    databaseName: str(r.databaseName),
    databaseUser: str(r.databaseUser),
    backups: arr(r.backups).map((b) => ({ backupId: str(b.backupId) ?? '', schedule: str(b.schedule), database: str(b.database) })),
  }
}

function dokployDeployment(r: Raw, kind: Kind, id: string): Deployment {
  return {
    deploymentId: str(r.deploymentId) ?? '',
    title: str(r.title),
    description: str(r.description),
    status: str(r.status),
    logPath: str(r.logPath),
    kind,
    serviceId: str(r.applicationId) ?? str(r.composeId) ?? id,
    createdAt: str(r.createdAt),
    finishedAt: str(r.finishedAt),
    errorMessage: str(r.errorMessage),
    log: null,
  }
}

const dokploy: Platform = {
  async projects() {
    return dokployProjects(await rawJson('GET', '/dokploy/project.all'))
  },
  async one(kind, id) {
    return dokployDetail((await rawJson<Raw>('GET', `/dokploy/${kind}.one${qs({ [`${kind}Id`]: id })}`)) ?? {})
  },
  async deployments(kind, id) {
    if (kind !== 'application' && kind !== 'compose') return []
    const target = kind === 'compose' ? `/dokploy/deployment.allByCompose${qs({ composeId: id })}` : `/dokploy/deployment.all${qs({ applicationId: id })}`
    return arr(await rawJson('GET', target)).map((d) => dokployDeployment(d, kind, id))
  },
  async act(kind, id, action) {
    await rawJson('POST', `/dokploy/${kind}.${action}`, { [`${kind}Id`]: id })
  },
  async restart(_kind, _id, appName) {
    // Like Android: restart every container of the service (Dokploy names them after appName).
    if (!appName) return
    const containers = arr(await rawJson('GET', '/dokploy/docker.getContainers'))
    const mine = containers.filter((c) => (str(c.name) ?? '').replace(/^\//, '').startsWith(appName))
    for (const c of mine) await rawJson('POST', '/dokploy/docker.restartContainer', { containerId: str(c.containerId) })
  },
  async cancelDeploy(kind, id) {
    await rawJson('POST', `/dokploy/${kind}.cancelDeployment`, { [`${kind}Id`]: id })
  },
}

/** Coolify "state:health" to the Dokploy words (Android `coolifyStatus`). */
export function coolifyStatus(raw: unknown): Status {
  const s = (str(raw) ?? '').toLowerCase()
  if (s.startsWith('restarting') || s.startsWith('starting')) return 'running'
  if (s.startsWith('running') && !s.endsWith('unhealthy')) return 'done'
  if (s.endsWith('unhealthy') || s.startsWith('degraded')) return 'error'
  return 'idle'
}

export function coolifyKind(type: string): Kind {
  switch (type.replace(/^standalone-/, '')) {
    case 'application':
      return 'application'
    case 'service':
      return 'compose'
    case 'mysql':
      return 'mysql'
    case 'mariadb':
      return 'mariadb'
    case 'mongodb':
      return 'mongo'
    case 'redis':
    case 'keydb':
    case 'dragonfly':
      return 'redis'
    default:
      return 'postgres'
  }
}

export function coolifyProjects(projects: unknown, envs: Record<string, unknown>, resources: unknown): Project[] {
  const byEnv = new Map<string, Raw[]>()
  for (const r of arr(resources)) {
    const key = str(r.environment_id) ?? ''
    byEnv.set(key, [...(byEnv.get(key) ?? []), r])
  }
  return arr(projects).map((p) => {
    const uuid = str(p.uuid) ?? ''
    return {
      id: uuid,
      name: str(p.name) ?? '',
      description: str(p.description),
      envs: arr(envs[uuid]).map((e) => ({
        name: str(e.name),
        services: (byEnv.get(str(e.id) ?? '') ?? []).map((r) => ({
          name: str(r.name) ?? '',
          appName: str(r.uuid),
          description: str(r.description),
          kind: coolifyKind(str(r.type) ?? ''),
          id: str(r.uuid) ?? '',
          status: coolifyStatus(r.status),
        })),
      })),
    }
  })
}

/** Coolify keeps logs as a JSON list of {output, hidden}; hidden entries are internal commands and may hold secrets. */
export function coolifyLog(raw: unknown): string[] | null {
  const text = str(raw)
  if (!text?.trim()) return null
  let entries: unknown
  try {
    entries = JSON.parse(text)
  } catch {
    return text.split('\n').filter((l) => l.trim())
  }
  if (!Array.isArray(entries)) return text.split('\n').filter((l) => l.trim())
  return entries.flatMap((e) => {
    if (e && typeof e === 'object') {
      const o = e as Raw
      if (o.hidden === true) return []
      return (str(o.output) ?? '').split('\n').filter((l) => l.trim())
    }
    return (str(e) ?? '').split('\n').filter((l) => l.trim())
  })
}

export function coolifyDeployment(r: Raw, appUuid: string): Deployment {
  const status = str(r.status)
  const ended = status === 'finished' || status === 'failed' || (status ?? '').startsWith('cancelled')
  const mapped = status === 'queued' || status === 'in_progress' ? 'running' : status === 'finished' ? 'done' : status === 'failed' ? 'error' : status
  return {
    deploymentId: str(r.deployment_uuid) ?? '',
    title: str(r.commit_message) ?? str(r.application_name),
    description: str(r.commit),
    status: mapped,
    logPath: null,
    kind: 'application',
    serviceId: appUuid,
    createdAt: str(r.created_at),
    finishedAt: ended ? str(r.updated_at) : null,
    errorMessage: null,
    log: coolifyLog(r.logs),
  }
}

const segment = (kind: Kind): string => (kind === 'application' ? 'applications' : kind === 'compose' ? 'services' : 'databases')

const coolify: Platform = {
  async projects() {
    const [projects, resources] = await Promise.all([rawJson<unknown>('GET', '/coolify/projects'), rawJson<unknown>('GET', '/coolify/resources')])
    const envs = Object.fromEntries(
      await Promise.all(
        arr(projects).map(async (p) => {
          const uuid = str(p.uuid) ?? ''
          return [uuid, await rawJson<unknown>('GET', `/coolify/projects/${encodeURIComponent(uuid)}/environments`)] as const
        }),
      ),
    )
    return coolifyProjects(projects, envs, resources)
  },
  async one(kind, id) {
    const a = (await rawJson<Raw>('GET', `/coolify/${segment(kind)}/${encodeURIComponent(id)}`)) ?? {}
    return {
      ...dokployDetail({}),
      name: str(a.name) ?? '',
      appName: id,
      status: coolifyStatus(a.status),
      repository: str(a.git_repository),
      branch: str(a.git_branch),
      dockerImage: str(a.docker_registry_image_name),
    }
  },
  async deployments(kind, id) {
    if (kind !== 'application') return []
    const body = await rawJson<unknown>('GET', `/coolify/deployments/applications/${encodeURIComponent(id)}${qs({ skip: 0, take: 20 })}`)
    const list = Array.isArray(body) ? body : (body as Raw | null)?.deployments
    return arr(list).map((d) => coolifyDeployment(d, id))
  },
  async act(kind, id, action) {
    if (action === 'deploy' || action === 'redeploy') {
      await rawJson('POST', `/coolify/deploy${qs({ uuid: id })}`)
      return
    }
    await rawJson('POST', `/coolify/${segment(kind)}/${encodeURIComponent(id)}/${action}`)
  },
  async restart(kind, id) {
    await rawJson('POST', `/coolify/${segment(kind)}/${encodeURIComponent(id)}/restart`)
  },
  async cancelDeploy(kind, id) {
    const running = (await coolify.deployments(kind, id)).find((d) => d.status === 'running')
    if (running) await rawJson('POST', `/coolify/deployments/${encodeURIComponent(running.deploymentId)}/cancel`)
  },
}

export function platform(id: PlatformId): Platform | null {
  return id === 'dokploy' ? dokploy : id === 'coolify' ? coolify : null
}

/** Find the deploy log path of a Dokploy deployment from the centralized list (deep links carry only the id). */
export async function findDeployment(deploymentId: string): Promise<Deployment | null> {
  const all = arr(await rawJson('GET', '/dokploy/deployment.allCentralized'))
  const r = all.find((d) => str(d.deploymentId) === deploymentId)
  if (!r) return null
  return dokployDeployment(r, str(r.composeId) ? 'compose' : 'application', str(r.applicationId) ?? str(r.composeId) ?? '')
}
