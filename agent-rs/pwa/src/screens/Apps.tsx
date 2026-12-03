// Apps (Android Apps.kt): projects, their environments and services, each with a status word and marker.
import { platform as platformOf, type Status, type Svc } from '@/api/platform'
import { t } from '@/lib/i18n'
import { useApi } from '@/state/query'
import { useSession } from '@/state/session'
import { Banner, K, Li, Screen, type Tone } from '@/ui/kit'
import { Load } from '@/ui/load'

export const statusTone: Record<Status, Tone> = { done: 'ok', running: 'warn', error: 'signal', idle: 'muted' }

export function statusWord(s: Status): string {
  return { done: t('Running'), running: t('Deploying'), error: t('Failed'), idle: t('Stopped') }[s]
}

const kindWord = (k: Svc['kind']): string => (k === 'application' ? t('App') : k === 'compose' ? t('Compose') : t('Database'))

export function Apps() {
  const { platform } = useSession()
  const p = platform ? platformOf(platform) : null
  const q = useApi(['projects', platform], () => (p ? p.projects() : Promise.resolve([])), { enabled: !!p, every: 30_000 })
  if (!p) {
    return (
      <Screen title={t('Apps')}>
        <Banner>{t('No app platform is set. Choose Dokploy or Coolify in Settings.')}</Banner>
      </Screen>
    )
  }
  const services = q.data?.flatMap((pr) => pr.envs.flatMap((e) => e.services)) ?? []
  const failed = services.filter((s) => s.status === 'error').length
  return (
    <Screen title={t('Apps')} sub={q.data ? (failed ? t('{n} failed', { n: failed }) : t('{n} services', { n: services.length })) : undefined}>
      <Load q={q} isEmpty={(d) => d.length === 0} empty={{ title: t('No projects yet.'), sub: t('Projects you create on the platform show up here.') }}>
        {(projects) => (
          <>
            {projects.map((pr) => (
              <section key={pr.id} aria-label={pr.name}>
                <K>{pr.name}</K>
                {pr.envs.map((env, i) => (
                  <div key={`${pr.id}-${env.name ?? i}`}>
                    {pr.envs.length > 1 && env.name && <p className="num pt-2 text-xs text-faint">{env.name}</p>}
                    {env.services.length === 0 && <p className="py-3 text-sm text-muted">{t('No services in this project.')}</p>}
                    {env.services.map((s) => (
                      <Li key={`${s.kind}-${s.id}`} tone={statusTone[s.status]} title={s.name} sub={`${kindWord(s.kind)} · ${statusWord(s.status)}`} href={`/apps/${s.kind}/${encodeURIComponent(s.id)}`} />
                    ))}
                  </div>
                ))}
              </section>
            ))}
          </>
        )}
      </Load>
    </Screen>
  )
}
