// One deploy (Android Deploy.kt): its status, the log as it is written, cancel while it runs, redeploy after a
// failure. Deep links carry only the deployment id: the log path is then found in Dokploy's central list.
import { useQueryClient } from '@tanstack/react-query'
import { useParams, useSearchParams } from 'react-router'
import { findDeployment, isKind, platform as platformOf, type Deployment } from '@/api/platform'
import { ago, dateTime } from '@/lib/fmt'
import { t } from '@/lib/i18n'
import { useAction, useApi } from '@/state/query'
import { useSession } from '@/state/session'
import { Banner, Btn, Confirm, ErrorLine, K, LogBox, Notice, Pill, Screen, type Tone } from '@/ui/kit'
import { LiveLog } from '@/ui/LiveLog'

function tone(status: string | null | undefined): Tone {
  return status === 'error' ? 'signal' : status === 'running' ? 'warn' : status === 'done' ? 'ok' : 'muted'
}

function word(status: string | null | undefined): string {
  return status === 'error' ? t('Failed') : status === 'running' ? t('Deploying') : status === 'done' ? t('Deployed') : (status ?? t('Unknown'))
}

export function Deploy() {
  const { deploymentId = '' } = useParams()
  const [search] = useSearchParams()
  const { platform } = useSession()
  const client = useQueryClient()
  const p = platformOf(platform ?? 'none')
  const kindParam = search.get('kind') ?? ''
  const id = search.get('id') ?? ''
  const kind = isKind(kindParam) ? kindParam : null

  // The deployment itself: from the service's list when we know the service, else from Dokploy's central list.
  const q = useApi<Deployment | null>(
    ['deployments', kind, id, deploymentId],
    async () => {
      if (p && kind && id) return (await p.deployments(kind, id)).find((d) => d.deploymentId === deploymentId) ?? null
      if (platform === 'dokploy') return findDeployment(deploymentId)
      return null
    },
    { every: 5_000 },
  )
  const d = q.data
  const path = search.get('path') ?? d?.logPath ?? null
  const running = d?.status === 'running'
  const serviceKind = kind ?? d?.kind ?? null
  const serviceId = id || d?.serviceId || ''

  const cancel = useAction(() => (p && serviceKind ? p.cancelDeploy(serviceKind, serviceId) : Promise.resolve()), { invalidate: [['deployments']], done: () => t('Deploy cancelled') })
  const redeploy = useAction(() => (p && serviceKind ? p.act(serviceKind, serviceId, 'redeploy') : Promise.resolve()), { invalidate: [['deployments'], ['projects']], done: () => t('Redeploy started') })

  return (
    <Screen title={d?.title || t('Deploy')} back={serviceKind && serviceId ? `/apps/${serviceKind}/${encodeURIComponent(serviceId)}` : true} sub={d ? `${dateTime(d.createdAt)} · ${ago(d.createdAt)}` : deploymentId}>
      {q.error && <ErrorLine error={q.error} onRetry={() => void q.refetch()} />}
      {d && <Pill tone={tone(d.status)}>{word(d.status)}</Pill>}
      {d?.status === 'error' && (
        <Notice
          action={
            <Btn variant="signal" busy={redeploy.isPending} onClick={() => redeploy.mutate(undefined)}>
              {t('Redeploy')}
            </Btn>
          }
        >
          {d.errorMessage ? `${d.errorMessage}. ` : ''}
          {t('Fix and push, or redeploy if the cause was temporary.')}
        </Notice>
      )}
      {running && (
        <Confirm
          title={t('Cancel this deploy?')}
          body={t('The build stops. The version that runs now keeps running.')}
          confirm={t('Cancel the deploy')}
          onConfirm={() => cancel.mutate(undefined)}
          trigger={(open) => (
            <Btn className="mt-4" busy={cancel.isPending} onClick={open}>
              {t('Cancel the deploy')}
            </Btn>
          )}
        />
      )}
      <K>{t('Log')}</K>
      {d?.log ? (
        <LogBox lines={d.log.map((line) => ({ line }))} empty={t('No log lines yet.')} />
      ) : path ? (
        <LiveLog target={`/logs/deployment?path=${encodeURIComponent(path)}`} empty={t('No log lines yet.')} onEnd={() => void client.invalidateQueries({ queryKey: ['deployments'] })} />
      ) : (
        !q.isPending && <Banner>{t('This deploy has no log on the server.')}</Banner>
      )}
    </Screen>
  )
}
