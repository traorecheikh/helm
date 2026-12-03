// One service (Android Service.kt + ServiceTabs.kt): status, the hero actions (redeploy with a confirmation,
// restart, start, stop with a confirmation), and tabs: deploys, logs, env history, data, notes.
import { useState } from 'react'
import { useParams, useSearchParams } from 'react-router'
import { agent } from '@/api/endpoints'
import { isDb, isKind, platform as platformOf, type Action, type Kind } from '@/api/platform'
import { dateTime, ago, size } from '@/lib/fmt'
import { t } from '@/lib/i18n'
import { useAction, useApi } from '@/state/query'
import { useSession } from '@/state/session'
import { Banner, Btn, Confirm, Empty, ErrorLine, K, Li, Loading, Pill, Screen, Stat, Tabs } from '@/ui/kit'
import { LiveLog } from '@/ui/LiveLog'
import { Load } from '@/ui/load'
import { statusTone, statusWord } from './Apps'

const deployable = (k: Kind) => k === 'application' || k === 'compose'

/** Dokploy names containers after the service's appName (`karma-web-1`, `karma-web.1.x`). */
export function containerOf(names: string[], appName: string | null): string | null {
  if (!appName) return null
  return names.find((n) => n.replace(/^\//, '') === appName) ?? names.find((n) => n.replace(/^\//, '').startsWith(appName)) ?? null
}

function Deploys({ kind, id }: { kind: Kind; id: string }) {
  const { platform } = useSession()
  const p = platformOf(platform ?? 'none')
  const q = useApi(['deployments', kind, id], () => (p ? p.deployments(kind, id) : Promise.resolve([])), { every: 15_000 })
  return (
    <Load q={q} isEmpty={(d) => d.length === 0} empty={{ title: t('No deploys yet.') }}>
      {(list) =>
        list.map((d) => (
          <Li
            key={d.deploymentId}
            tone={d.status === 'error' ? 'signal' : d.status === 'running' ? 'warn' : d.status === 'done' ? 'ok' : 'muted'}
            title={d.title || d.deploymentId}
            sub={[d.description, d.status === 'error' ? d.errorMessage || t('Failed') : d.status === 'running' ? t('Deploying') : d.status === 'done' ? t('Deployed') : d.status].filter(Boolean).join(' · ')}
            right={ago(d.createdAt)}
            href={`/deploy/${encodeURIComponent(d.deploymentId)}?kind=${kind}&id=${encodeURIComponent(id)}${d.logPath ? `&path=${encodeURIComponent(d.logPath)}` : ''}`}
          />
        ))
      }
    </Load>
  )
}

function Logs({ appName }: { appName: string | null }) {
  const containers = useApi(['containers'], agent.containers)
  const name = containerOf(containers.data?.map((c) => c.name) ?? [], appName)
  if (containers.isPending) return <Loading />
  if (containers.error) return <ErrorLine error={containers.error} onRetry={() => void containers.refetch()} />
  if (!name) return <Empty title={t('No running container.')} sub={t('Start the service to read its logs.')} />
  return <LiveLog target={`/logs/container/${encodeURIComponent(name)}?tail=200`} empty={t('No log lines yet.')} />
}

const diffWord = (type: string): string => (type === 'added' ? t('Added') : type === 'removed' ? t('Removed') : type === 'changed' ? t('Changed') : type)

/** What one version changed against the one before (values masked by the agent). */
function EnvDiff({ kind, id, a, b }: { kind: Kind; id: string; a: string; b: string }) {
  const q = useApi(['env-diff', kind, id, a, b], () => agent.envDiff(kind, id, a, b))
  return (
    <div className="mb-2 rounded-2xl bg-raise px-4">
      <Load q={q} isEmpty={(d) => !d.some((r) => r.type !== 'same')} empty={{ title: t('No key changed') }}>
        {(rows) =>
          rows
            .filter((r) => r.type !== 'same')
            .map((r) => (
              <Li
                key={r.key}
                tone={r.type === 'added' ? 'ok' : r.type === 'removed' ? 'signal' : 'warn'}
                title={<span className="num">{r.key}</span>}
                sub={r.type === 'changed' ? `${r.old ?? ''} → ${r.new ?? ''}` : (r.new ?? r.old ?? undefined)}
                right={diffWord(r.type)}
              />
            ))
        }
      </Load>
    </div>
  )
}

function EnvHistory({ kind, id }: { kind: Kind; id: string }) {
  const q = useApi(['env-history', kind, id], () => agent.envHistory(kind, id))
  const [open, setOpen] = useState<string | null>(null)
  return (
    <Load q={q} isEmpty={(d) => d.length === 0} empty={{ title: t('No changes recorded.'), sub: t('Helm keeps a version each time the variables change.') }}>
      {(list) =>
        list.map((c) => (
          <div key={c.sha}>
            <Li
              title={dateTime(c.at)}
              sub={c.changedKeys.join(', ') || t('No key changed')}
              right={c.sha.slice(0, 7)}
              onClick={c.prevSha ? () => setOpen(open === c.sha ? null : c.sha) : undefined}
            />
            {open === c.sha && c.prevSha && <EnvDiff kind={kind} id={id} a={c.prevSha} b={c.sha} />}
          </div>
        ))
      }
    </Load>
  )
}

function Data({ container }: { container: string | null }) {
  const [database, setDatabase] = useState<string | undefined>()
  const [sql, setSql] = useState('SELECT now()')
  const info = useApi(['db', container, database], () => agent.dbInfo(container ?? '', database), { enabled: !!container })
  const run = useAction((v: { sql: string }) => agent.dbQuery(container ?? '', v.sql, database))
  if (!container) return <Empty title={t('No running container.')} sub={t('Start the database to look inside.')} />
  return (
    <>
      <Load q={info}>
        {(d) => (
          <>
            <Stat label={t('Database')} value={d.database} />
            <Stat label={t('Size')} value={size(d.sizeBytes)} />
            <Stat label={t('Connections')} value={`${d.activeConnections} / ${d.maxConnections}`} />
            <Stat label={t('Version')} value={d.version} />
            {d.databases.length > 1 && (
              <label className="block py-2">
                <span className="mb-1 block text-sm text-muted">{t('Database')}</span>
                <select className="min-h-12 w-full rounded-2xl border border-line bg-card px-4" value={database ?? d.database} onChange={(e) => setDatabase(e.target.value)}>
                  {d.databases.map((x) => (
                    <option key={x.name} value={x.name}>
                      {x.name}
                    </option>
                  ))}
                </select>
              </label>
            )}
            <K>{t('Largest tables')}</K>
            {d.largestTables.map((x) => (
              <Stat key={x.name} label={x.name} value={`${size(x.bytes)} · ${x.rows} ${t('rows')}`} />
            ))}
          </>
        )}
      </Load>
      <K>{t('Read-only query')}</K>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          run.mutate({ sql })
        }}
      >
        <label className="block">
          <span className="sr-only">{t('SQL')}</span>
          <textarea value={sql} onChange={(e) => setSql(e.target.value)} maxLength={4000} rows={4} spellCheck={false} className="num w-full rounded-2xl border border-line bg-card p-3 text-sm outline-none focus:border-signal" />
        </label>
        <Btn type="submit" variant="ink" busy={run.isPending} disabled={!sql.trim()} className="mt-2">
          {t('Run')}
        </Btn>
      </form>
      {run.error && <ErrorLine error={run.error} />}
      {run.data && (
        <div className="mt-3">
          <p className="num text-sm text-muted">
            {run.data.summary}
            {run.data.truncated ? ` · ${t('truncated')}` : ''}
          </p>
          <div className="mt-2 overflow-x-auto">
            <table className="num w-full text-left text-xs">
              <thead>
                <tr>
                  {run.data.columns.map((c) => (
                    <th key={c} className="border-b border-line px-2 py-1.5 font-medium text-faint">
                      {c}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {run.data.rows.map((r, i) => (
                  <tr key={i}>
                    {r.map((cell, j) => (
                      <td key={j} className="border-b border-line px-2 py-1.5 whitespace-nowrap">
                        {cell}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </>
  )
}

function Notes({ id }: { id: string }) {
  const { isOwner } = useSession()
  const q = useApi(['notes'], agent.notes)
  const [draft, setDraft] = useState<string | null>(null)
  const save = useAction((text: string) => agent.setNote(id, text), { invalidate: [['notes']], done: () => t('Note saved'), onDone: () => setDraft(null) })
  const note = q.data?.find((n) => n.serviceId === id)
  return (
    <Load q={q}>
      {() =>
        draft !== null ? (
          <form
            onSubmit={(e) => {
              e.preventDefault()
              save.mutate(draft.trim())
            }}
          >
            <label className="block">
              <span className="sr-only">{t('Note')}</span>
              <textarea value={draft} onChange={(e) => setDraft(e.target.value)} maxLength={2000} rows={5} className="w-full rounded-2xl border border-line bg-card p-3 text-[15px] outline-none focus:border-signal" />
            </label>
            <div className="mt-2 flex gap-2">
              <Btn type="submit" variant="ink" busy={save.isPending}>
                {t('Save')}
              </Btn>
              <Btn onClick={() => setDraft(null)}>{t('Cancel')}</Btn>
            </div>
          </form>
        ) : (
          <>
            {note?.text ? (
              <>
                <p className="py-3 text-[15px] whitespace-pre-wrap">{note.text}</p>
                <p className="text-sm text-muted">{[note.author, note.at ? ago(note.at) : null].filter(Boolean).join(' · ')}</p>
              </>
            ) : (
              <Empty title={t('No note.')} sub={t('A note helps whoever looks at this service next.')} />
            )}
            {isOwner && (
              <Btn className="mt-3" onClick={() => setDraft(note?.text ?? '')}>
                {note?.text ? t('Edit note') : t('Add a note')}
              </Btn>
            )}
          </>
        )
      }
    </Load>
  )
}

export function Service() {
  const params = useParams()
  const [search, setSearch] = useSearchParams()
  const { platform, isOwner } = useSession()
  const kind = params.kind && isKind(params.kind) ? params.kind : null
  const id = params.id ?? ''
  const p = platformOf(platform ?? 'none')
  const q = useApi(['service', kind, id], () => (p && kind ? p.one(kind, id) : Promise.reject(new Error(t('Unknown service')))), { enabled: !!(p && kind), every: 10_000 })
  const containers = useApi(['containers'], agent.containers, { enabled: !!kind && isDb(kind) })
  const act = useAction((a: Action) => (p && kind ? p.act(kind, id, a) : Promise.resolve()), {
    invalidate: [['service', kind, id], ['projects'], ['deployments', kind, id]],
    done: (_, a) => ({ deploy: t('Deploy started'), redeploy: t('Redeploy started'), start: t('Starting'), stop: t('Stopped') })[a],
  })
  const restart = useAction(() => (p && kind ? p.restart(kind, id, q.data?.appName ?? null) : Promise.resolve()), { invalidate: [['service', kind, id]], done: () => t('Restarting') })

  if (!kind || !p) {
    return (
      <Screen title={t('Service')} back="/apps">
        <Banner>{t('This service is not known here.')}</Banner>
      </Screen>
    )
  }
  const d = q.data
  const tab = search.get('tab') ?? (deployable(kind) ? 'deploys' : 'logs')
  const busy = act.isPending || restart.isPending
  const dbContainer = isDb(kind) ? containerOf(containers.data?.map((c) => c.name) ?? [], d?.appName ?? null) : null
  const tabs = [
    ...(deployable(kind) ? [{ value: 'deploys', label: t('Deploys'), content: <Deploys kind={kind} id={id} /> }] : []),
    { value: 'logs', label: t('Logs'), content: <Logs appName={d?.appName ?? null} /> },
    ...(isOwner && deployable(kind) ? [{ value: 'env', label: t('Env'), content: <EnvHistory kind={kind} id={id} /> }] : []),
    ...(isOwner && kind === 'postgres' ? [{ value: 'data', label: t('Data'), content: <Data container={dbContainer} /> }] : []),
    { value: 'notes', label: t('Notes'), content: <Notes id={id} /> },
  ]

  return (
    <Screen title={d?.name ?? t('Service')} back="/apps" sub={d ? [d.appName, d.branch ? `@${d.branch}` : null].filter(Boolean).join(' ') : undefined}>
      {q.isPending && <Loading />}
      {q.error && <ErrorLine error={q.error} onRetry={() => void q.refetch()} />}
      {d && (
        <>
          <Pill tone={statusTone[d.status]}>{statusWord(d.status)}</Pill>
          <div className="mt-4 grid grid-cols-2 gap-2">
            {deployable(kind) && (
              <Confirm
                title={t('Redeploy {name}?', { name: d.name })}
                body={t('The service is rebuilt from {source}. It keeps running until the new version is ready.', { source: d.branch ? `${d.repository ?? ''}@${d.branch}` : (d.dockerImage ?? t('its source')) })}
                confirm={t('Redeploy')}
                danger={false}
                onConfirm={() => act.mutate('redeploy')}
                trigger={(open) => (
                  <Btn variant="signal" className="col-span-2" busy={act.isPending && act.variables === 'redeploy'} disabled={busy} onClick={open}>
                    {t('Redeploy')}
                  </Btn>
                )}
              />
            )}
            {d.status === 'idle' ? (
              <Btn variant="ink" disabled={busy} onClick={() => act.mutate('start')}>
                {t('Start')}
              </Btn>
            ) : (
              <Btn disabled={busy} busy={restart.isPending} onClick={() => restart.mutate(undefined)}>
                {t('Restart')}
              </Btn>
            )}
            <Confirm
              title={t('Stop {name}?', { name: d.name })}
              body={t('Visitors get an error until you start it again.')}
              confirm={t('Stop')}
              onConfirm={() => act.mutate('stop')}
              trigger={(open) => (
                <Btn variant="plain" disabled={busy || d.status === 'idle'} onClick={open}>
                  {t('Stop')}
                </Btn>
              )}
            />
          </div>
          <div className="mt-5">
            <Tabs label={t('Service')} value={tabs.some((x) => x.value === tab) ? tab : (tabs[0]?.value ?? 'logs')} onChange={(v) => setSearch({ tab: v }, { replace: true })} tabs={tabs} />
          </div>
        </>
      )}
    </Screen>
  )
}
