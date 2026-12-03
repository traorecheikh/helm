// Server (Android Server.kt, ServerHealth.kt, ServerChecks.kt, ServerOps.kt, ServerUptime.kt, Audit.kt): the
// machine at a glance, then one row per health check; each row opens a sheet with the detail and its actions.
import { useState, type ReactNode } from 'react'
import { useNavigate, useSearchParams } from 'react-router'
import { rawJson, type Schemas } from '@/api/client'
import { agent } from '@/api/endpoints'
import { ago, clock, count, dateTime, day, duration, flag, pct, size, unix } from '@/lib/fmt'
import { pick, t } from '@/lib/i18n'
import { useAction, useApi } from '@/state/query'
import { useSession } from '@/state/session'
import { Banner, Btn, Confirm, DayBars, Empty, K, Li, Meter, Notice, Pill, Screen, Seg, Sheet, Spark, Stat, TextBtn, Toggle, type Tone } from '@/ui/kit'
import { Load } from '@/ui/load'

type SheetId = 'updates' | 'certs' | 'dns' | 'mail' | 'web' | 'secrets' | 'logs' | 'jobs' | 'files' | 'disk' | 'docker' | 'audit'

function UpdatesSheet() {
  const { isOwner } = useSession()
  const q = useApi(['updates'], agent.updates)
  const install = useAction(() => agent.installUpdates(), { invalidate: [['updates']], done: () => t('Updates are installing. This screen updates by itself.') })
  const auto = useAction((v: boolean) => agent.setAutoReboot(v), { invalidate: [['updates']] })
  const schedule = useAction((at: 'quiet' | 'now') => agent.scheduleReboot(at), { invalidate: [['updates']], done: (r) => (r.scheduledReboot ? t('Reboot planned at {time}', { time: clock(r.scheduledReboot) }) : null) })
  const cancel = useAction(() => agent.cancelReboot(), { invalidate: [['updates']], done: () => t('Reboot cancelled') })
  return (
    <Load q={q}>
      {(u) => (
        <>
          {u.rebootRequired && <Notice>{pick(u.rebootReason, u.rebootReasonFr) || t('Reboot required to finish updates. Nothing is broken; pick a quiet moment.')}</Notice>}
          <Stat label={t('Waiting updates')} value={count(u.pending.length)} tone={u.pending.some((p) => p.group === 'security') ? 'warn' : 'ink'} />
          <Stat label={t('Kernel')} value={u.runningKernel} />
          <Stat label={t('Quiet hour')} value={u.quietSlot} />
          {u.unattended.lastRun && <Stat label={t('Automatic updates')} value={ago(u.unattended.lastRun)} />}
          {u.pending.length > 0 && (
            <>
              <K>{t('Packages')}</K>
              {u.pending.slice(0, 30).map((p) => (
                <Li key={p.name} title={p.name} sub={<span className="num">{`${p.from} → ${p.to}`}</span>} right={p.group === 'security' ? t('Security') : undefined} />
              ))}
            </>
          )}
          {isOwner && (
            <>
              <Toggle checked={u.autoReboot} disabled={auto.isPending} onChange={(v) => auto.mutate(v)} label={t('Reboot by itself at the quiet hour')} sub={t('Only when an update needs it.')} />
              {u.pending.length > 0 && (
                <Btn variant="ink" className="mt-3" busy={install.isPending} onClick={() => install.mutate(undefined)}>
                  {t('Install updates')}
                </Btn>
              )}
              <K>{t('Reboot')}</K>
              {u.scheduledReboot ? (
                <>
                  <Stat label={t('Planned')} value={dateTime(u.scheduledReboot)} tone="warn" />
                  <Btn className="mt-2" busy={cancel.isPending} onClick={() => cancel.mutate(undefined)}>
                    {t('Cancel the reboot')}
                  </Btn>
                </>
              ) : (
                <div className="flex flex-col gap-2">
                  <Btn busy={schedule.isPending && schedule.variables === 'quiet'} onClick={() => schedule.mutate('quiet')}>
                    {t('Reboot at the quiet hour')}
                  </Btn>
                  <Confirm
                    title={t('Reboot now?')}
                    body={t('Your sites are down for a few minutes while the server restarts.')}
                    confirm={t('Reboot now')}
                    onConfirm={() => schedule.mutate('now')}
                    trigger={(open) => <Btn onClick={open}>{t('Reboot now')}</Btn>}
                  />
                </div>
              )}
            </>
          )}
        </>
      )}
    </Load>
  )
}

function certTone(days: number): Tone {
  return days < 7 ? 'signal' : days < 14 ? 'warn' : 'ok'
}

function CertsSheet() {
  const q = useApi(['certs'], agent.certs)
  return (
    <Load q={q} isEmpty={(d) => !d.length} empty={{ title: t('No certificates found.') }}>
      {(list) => list.map((c) => <Li key={c.domain} tone={certTone(c.daysLeft)} title={c.domain} sub={`${c.issuer} · ${day(c.notAfter)}${c.autoRenew ? ` · ${t('renews by itself')}` : ''}`} right={t('{n} d', { n: c.daysLeft })} />)}
    </Load>
  )
}

function DnsSheet() {
  const q = useApi(['dns'], agent.dns)
  return (
    <Load q={q} isEmpty={(d) => !d.length} empty={{ title: t('No domains found.') }}>
      {(list) => list.map((r) => <Li key={r.host} tone={r.status === 'ok' ? 'ok' : 'signal'} title={r.host} sub={<span className="num">{[...r.a, ...r.aaaa].join(', ') || t('No record')}</span>} right={r.status === 'ok' ? t('Points here') : t('Points elsewhere')} />)}
    </Load>
  )
}

function MailSheet() {
  const q = useApi(['mail'], agent.mail)
  return (
    <Load q={q} isEmpty={(d) => !d.domains.length && !d.queue} empty={{ title: t('No mail server found.'), sub: t('Mail checks run when Stalwart is installed.') }}>
      {(m) => (
        <>
          {m.queue && <Stat label={t('Queue')} value={`${m.queue.size} · ${t('{n} deferred', { n: m.queue.deferred })}`} tone={m.queue.deferred ? 'warn' : 'ink'} />}
          {m.domains.map((d) => (
            <div key={d.name}>
              <K>{d.name}</K>
              {(['mx', 'spf', 'dkim', 'dmarc'] as const).map((k) => (
                <Stat key={k} label={k.toUpperCase()} value={d[k].ok ? t('OK') : pick(d[k].fix, d[k].fixFr) || t('Missing')} tone={d[k].ok ? 'ok' : 'warn'} />
              ))}
            </div>
          ))}
        </>
      )}
    </Load>
  )
}

/** One site in detail: traffic per minute, top and slowest paths, countries. */
function WebHost({ name, onBack }: { name: string; onBack: () => void }) {
  const q = useApi(['web', name], () => agent.webHost(name))
  return (
    <>
      <TextBtn onClick={onBack}>{t('All sites')}</TextBtn>
      <Load q={q}>
        {(s) => (
          <>
            <h3 className="mt-3 text-lg font-semibold">{s.host}</h3>
            <Stat label={t('Requests')} value={count(s.requests)} />
            <Stat label={t('Errors')} value={pct(s.errorRate, 1)} tone={s.errorRate >= 5 ? 'signal' : s.errorRate >= 1 ? 'warn' : 'ink'} />
            <Stat label="p50 / p95" value={`${Math.round(s.p50Ms)} / ${Math.round(s.p95Ms)} ms`} />
            <Stat label={t('Visitors')} value={count(s.uniqueVisitors)} />
            {s.requestsPerMin.length > 1 && <Spark points={s.requestsPerMin} label={t('Requests per minute')} />}
            {s.topPaths.length > 0 && <K>{t('Most visited')}</K>}
            {s.topPaths.map((p) => (
              <Li key={`top-${p.path}`} title={<span className="num">{p.path}</span>} right={count(p.count)} />
            ))}
            {s.slowestPaths.length > 0 && <K>{t('Slowest')}</K>}
            {s.slowestPaths.map((p) => (
              <Li key={`slow-${p.path}`} title={<span className="num">{p.path}</span>} right={typeof p.avgMs === 'number' ? `${Math.round(p.avgMs)} ms` : count(p.count)} />
            ))}
            {s.countries.length > 0 && <K>{t('Countries')}</K>}
            {s.countries.map((c) => (
              <Li key={c.code} title={`${flag(c.code)} ${c.code}`} right={count(c.count)} />
            ))}
          </>
        )}
      </Load>
    </>
  )
}

function WebSheet() {
  const q = useApi(['web'], agent.web)
  const [host, setHost] = useState<string | null>(null)
  if (host) return <WebHost name={host} onBack={() => setHost(null)} />
  return (
    <Load q={q} isEmpty={(d) => !d.length} empty={{ title: t('No traffic yet.') }}>
      {(list) =>
        list.map((s) => (
          <Li
            key={s.host}
            tone={s.errorRate >= 5 ? 'signal' : s.errorRate >= 1 ? 'warn' : undefined}
            title={s.host}
            sub={`${t('{n} requests', { n: count(s.requests) })} · p95 ${Math.round(s.p95Ms)} ms · ${t('{n} visitors', { n: count(s.uniqueVisitors) })}`}
            right={pct(s.errorRate, 1)}
            onClick={() => setHost(s.host)}
          />
        ))
      }
    </Load>
  )
}

function SecretsSheet() {
  const q = useApi(['secrets'], agent.secrets)
  return (
    <Load q={q} isEmpty={(d) => !d.length} empty={{ title: t('No leaked secret found.'), sub: t('Helm reads the container logs for keys and tokens.') }}>
      {(list) => list.map((f, i) => <Li key={`${f.container}-${f.pattern}-${i}`} tone="signal" title={f.pattern} sub={`${f.container}${f.sample ? ` · ${f.sample}` : ''}`} right={f.lastSeen ? ago(f.lastSeen) : undefined} />)}
    </Load>
  )
}

function LogsSheet() {
  const { isOwner } = useSession()
  const q = useApi(['logwatch'], agent.logwatch)
  const set = useAction((v: { enabled: boolean; burst: number }) => agent.setLogwatch(v), { invalidate: [['logwatch']] })
  return (
    <Load q={q}>
      {(l) => (
        <>
          <Toggle checked={l.settings.enabled} disabled={!isOwner || set.isPending} onChange={(enabled) => set.mutate({ enabled, burst: l.settings.burst })} label={t('Watch the logs for crashes')} sub={t('Alert after {n} errors in a minute.', { n: l.settings.burst })} />
          {isOwner && (
            <div className="py-2">
              <Seg
                label={t('Errors in a minute')}
                value={String(l.settings.burst)}
                onChange={(v) => set.mutate({ enabled: l.settings.enabled, burst: Number(v) })}
                options={['5', '20', '50'].map((v) => ({ value: v, label: v }))}
              />
            </div>
          )}
          <K>{t('Detections')}</K>
          {l.detections.length === 0 && <p className="py-3 text-sm text-muted">{t('No crash detected.')}</p>}
          {l.detections.map((e) => (
            <Li key={e.id} tone="warn" title={pick(e.title, e.titleFr) || e.kind || e.type} sub={pick(e.message, e.messageFr)} right={ago(e.at)} />
          ))}
        </>
      )}
    </Load>
  )
}

function JobsSheet() {
  const q = useApi(['schedules'], agent.schedules)
  return (
    <Load q={q} isEmpty={(d) => !d.length} empty={{ title: t('No scheduled jobs.') }}>
      {(list) => list.map((s) => <Li key={`${s.serviceKind}-${s.serviceId}`} title={s.serviceName || s.serviceId} sub={s.projectName ?? s.serviceKind} href={`/apps/${s.serviceKind}/${encodeURIComponent(s.serviceId)}`} />)}
    </Load>
  )
}

function DiffView({ path, a, b }: { path: string; a: string; b: string }) {
  const q = useApi(['watchdog', 'diff', path, a, b], () => agent.watchdogDiff(path, a, b))
  return (
    <Load q={q} isEmpty={(d) => !d.length} empty={{ title: t('No difference.') }}>
      {(lines) => (
        <pre className="num mt-2 overflow-x-auto rounded-2xl bg-raise p-2 text-xs leading-5">
          {lines.map((l, i) => (
            <div key={i} className={l.type === 'add' ? 'bg-ok-soft text-ok' : l.type === 'del' ? 'bg-bad-soft text-bad' : ''}>
              <span aria-hidden>{l.type === 'add' ? '+ ' : l.type === 'del' ? '- ' : '  '}</span>
              <span className="sr-only">{l.type === 'add' ? t('added') : l.type === 'del' ? t('removed') : ''}</span>
              {l.text}
            </div>
          ))}
        </pre>
      )}
    </Load>
  )
}

function FilesSheet() {
  const { isOwner } = useSession()
  const q = useApi(['watchdog'], agent.watchdog)
  const [open, setOpen] = useState<{ path: string; a: string; b: string } | null>(null)
  return (
    <Load q={q} isEmpty={(d) => !d.length} empty={{ title: t('No watched file changed.') }}>
      {(files) =>
        files.map((f) => (
          <div key={f.path}>
            <K className="normal-case">{f.path}</K>
            {f.changes.length === 0 && <p className="py-2 text-sm text-muted">{t('No change.')}</p>}
            {f.changes.map((c) => (
              <div key={c.sha}>
                <Li
                  title={dateTime(c.at)}
                  sub={<span className="num">{`+${c.added} −${c.removed}`}</span>}
                  onClick={isOwner ? () => setOpen(open?.b === c.sha ? null : { path: f.path, a: c.prevSha, b: c.sha }) : undefined}
                />
                {open?.b === c.sha && open.path === f.path && <DiffView path={f.path} a={c.prevSha} b={c.sha} />}
              </div>
            ))}
          </div>
        ))
      }
    </Load>
  )
}

const cleanWord = (id: string): string => ({ images: t('Unused images'), buildCache: t('Build cache'), containers: t('Stopped containers'), volumes: t('Unused volumes'), logs: t('Old logs') })[id] ?? id

function DiskSheet() {
  const { isOwner } = useSession()
  const stats = useApi(['stats'], agent.stats)
  const q = useApi(['disk', 'preview'], agent.diskPreview)
  const [picked, setPicked] = useState<string[] | null>(null)
  const clean = useAction((items: string[]) => agent.diskClean(items), { invalidate: [['disk'], ['stats']], done: (r) => t('Freed {size}', { size: size(r.freedBytes) }), onDone: () => setPicked(null) })
  return (
    <>
      {stats.data && <Meter label={t('Disk')} value={stats.data.diskTotalBytes ? stats.data.diskUsedBytes / stats.data.diskTotalBytes : 0} detail={`${size(stats.data.diskUsedBytes)} / ${size(stats.data.diskTotalBytes)}`} />}
      <Load q={q} isEmpty={(d) => !d.items.length} empty={{ title: t('Nothing to clean.') }}>
        {(d) => {
          const chosen = picked ?? d.items.map((i) => i.id)
          const total = d.items.filter((i) => chosen.includes(i.id)).reduce((n, i) => n + i.bytes, 0)
          return (
            <>
              <K>{t('Can be freed')}</K>
              {d.items.map((i) =>
                isOwner ? (
                  <Toggle key={i.id} checked={chosen.includes(i.id)} onChange={(on) => setPicked(on ? [...chosen, i.id] : chosen.filter((x) => x !== i.id))} label={cleanWord(i.id)} sub={`${size(i.bytes)} · ${count(i.count)}`} />
                ) : (
                  <Stat key={i.id} label={cleanWord(i.id)} value={size(i.bytes)} />
                ),
              )}
              {isOwner && (
                <Confirm
                  title={t('Free {size}?', { size: size(total) })}
                  body={t('Docker deletes what no container uses. Running apps are not touched.')}
                  confirm={t('Clean')}
                  onConfirm={() => clean.mutate(chosen)}
                  trigger={(open) => (
                    <Btn variant="ink" className="mt-3" busy={clean.isPending} disabled={!chosen.length} onClick={open}>
                      {t('Clean {size}', { size: size(total) })}
                    </Btn>
                  )}
                />
              )}
            </>
          )
        }}
      </Load>
    </>
  )
}

function DockerSheet() {
  const { isOwner, platform } = useSession()
  const host = useApi(['host'], agent.host)
  const cleanAll = useAction(() => rawJson('POST', '/dokploy/settings.cleanAll', {}), { invalidate: [['disk'], ['host']], done: () => t('Docker cleaned') })
  const reload = useAction(() => rawJson('POST', '/dokploy/settings.reloadTraefik', {}), { done: () => t('Traefik reloaded') })
  return (
    <>
      <Load q={host}>
        {(h) => (
          <>
            {Object.entries(h.dockerDisk).map(([k, v]) => (
              <Stat key={k} label={cleanWord(k)} value={size(v)} />
            ))}
          </>
        )}
      </Load>
      {platform === 'dokploy' && (
        <div className="mt-4 flex flex-col gap-2">
          {isOwner && (
            <Confirm
              title={t('Clean Docker?')}
              body={t('Dokploy removes unused images, volumes and build cache. Running apps are not touched.')}
              confirm={t('Clean Docker')}
              onConfirm={() => cleanAll.mutate(undefined)}
              trigger={(open) => (
                <Btn busy={cleanAll.isPending} onClick={open}>
                  {t('Clean Docker')}
                </Btn>
              )}
            />
          )}
          <Confirm
            title={t('Reload Traefik?')}
            body={t('Sites pause for a second while the proxy reloads its routes.')}
            confirm={t('Reload Traefik')}
            danger={false}
            onConfirm={() => reload.mutate(undefined)}
            trigger={(open) => (
              <Btn busy={reload.isPending} onClick={open}>
                {t('Reload Traefik')}
              </Btn>
            )}
          />
        </div>
      )}
    </>
  )
}

function AuditSheet() {
  const { isOwner } = useSession()
  const q = useApi(['vulns'], agent.vulns, { every: 30_000 })
  const run = useAction(() => agent.vulnsRun(), { invalidate: [['vulns']], done: () => t('Scan started. This screen updates by itself.') })
  const fixHost = useAction(() => agent.vulnsFixHost(), { invalidate: [['vulns'], ['updates']], done: (r) => pick(r.message, r.messageFr) })
  return (
    <Load q={q}>
      {(v) => (
        <>
          {!v.installed && <Banner>{t('Trivy is not installed on the server, so images are not scanned.')}</Banner>}
          {v.running && <Banner>{t('A scan is running. This screen updates by itself.')}</Banner>}
          {v.counts && (
            <>
              <Stat label={t('Critical')} value={count(v.counts.critical)} tone={v.counts.critical ? 'signal' : 'ok'} />
              <Stat label={t('High')} value={count(v.counts.high)} tone={v.counts.high ? 'warn' : 'ok'} />
            </>
          )}
          {v.at && <Stat label={t('Last scan')} value={ago(v.at)} />}
          {(v.targets ?? [])
            .filter((x) => x.counts.critical + x.counts.high > 0)
            .map((x) => (
              <Li key={`${x.kind}-${x.target}`} tone={x.counts.critical ? 'signal' : 'warn'} title={x.service?.name ?? x.target} sub={<span className="num">{x.target}</span>} right={`${x.counts.critical} / ${x.counts.high}`} />
            ))}
          {isOwner && v.installed && (
            <div className="mt-4 flex flex-col gap-2">
              <Btn busy={run.isPending} disabled={v.running} onClick={() => run.mutate(undefined)}>
                {t('Scan now')}
              </Btn>
              <Confirm
                title={t('Fix the server packages?')}
                body={t('Installs the fixed versions of the vulnerable system packages.')}
                confirm={t('Fix the server')}
                danger={false}
                onConfirm={() => fixHost.mutate(undefined)}
                trigger={(open) => (
                  <Btn busy={fixHost.isPending} onClick={open}>
                    {t('Fix the server')}
                  </Btn>
                )}
              />
            </div>
          )}
        </>
      )}
    </Load>
  )
}

const SHEETS: Record<SheetId, { title: () => string; body: () => ReactNode; owner?: boolean }> = {
  updates: { title: () => t('Updates and reboot'), body: () => <UpdatesSheet /> },
  certs: { title: () => t('Certificates'), body: () => <CertsSheet /> },
  dns: { title: () => t('DNS'), body: () => <DnsSheet /> },
  mail: { title: () => t('Mail'), body: () => <MailSheet /> },
  web: { title: () => t('Websites'), body: () => <WebSheet /> },
  secrets: { title: () => t('Leaked secrets'), body: () => <SecretsSheet />, owner: true },
  logs: { title: () => t('Log watch'), body: () => <LogsSheet /> },
  jobs: { title: () => t('Scheduled jobs'), body: () => <JobsSheet /> },
  files: { title: () => t('Config changes'), body: () => <FilesSheet /> },
  disk: { title: () => t('Disk'), body: () => <DiskSheet /> },
  docker: { title: () => t('Docker'), body: () => <DockerSheet /> },
  audit: { title: () => t('Vulnerabilities'), body: () => <AuditSheet /> },
}

export const isSheet = (v: string | null): v is SheetId => v !== null && v in SHEETS

export function Server() {
  const { isOwner } = useSession()
  const navigate = useNavigate()
  const [params, setParams] = useSearchParams()
  const stats = useApi(['stats'], agent.stats, { every: 15_000 })
  const host = useApi(['host'], agent.host)
  const sheet = params.get('sheet')
  const open = (id: SheetId) => setParams({ sheet: id })
  const h = host.data
  const rows: { id: SheetId; sub?: string; tone?: Tone }[] = [
    { id: 'updates', sub: h ? (h.rebootRequired ? t('Reboot required') : h.pendingUpdates ? t('{n} waiting', { n: h.pendingUpdates }) : t('Up to date')) : undefined, tone: h?.rebootRequired || h?.securityUpdates ? 'warn' : undefined },
    { id: 'audit' },
    { id: 'certs' },
    { id: 'web' },
    { id: 'dns' },
    { id: 'mail' },
    ...(isOwner ? [{ id: 'secrets' as const }] : []),
    { id: 'logs' },
    { id: 'jobs' },
    { id: 'files' },
    { id: 'disk' },
    { id: 'docker' },
  ]
  return (
    <Screen title={t('Server')} sub={stats.data ? `${stats.data.hostname} · ${t('up {d}', { d: duration(stats.data.uptimeSeconds) })}` : undefined}>
      <Load q={stats}>
        {(s) => (
          <>
            <Meter label={t('CPU')} value={s.cpuPercent / 100} detail={pct(s.cpuPercent)} />
            <Meter label={t('Memory')} value={s.memTotalBytes ? s.memUsedBytes / s.memTotalBytes : 0} detail={`${size(s.memUsedBytes)} / ${size(s.memTotalBytes)}`} />
            <Meter label={t('Disk')} value={s.diskTotalBytes ? s.diskUsedBytes / s.diskTotalBytes : 0} detail={`${size(s.diskUsedBytes)} / ${size(s.diskTotalBytes)}`} />
          </>
        )}
      </Load>
      <K>{t('Health')}</K>
      {rows.map((r) => (
        <Li key={r.id} title={SHEETS[r.id].title()} sub={r.sub} tone={r.tone} onClick={() => open(r.id)} />
      ))}
      <K>{t('More')}</K>
      <Li title={t('Uptime')} onClick={() => navigate('/server/uptime')} />
      <Li title={t('Containers')} onClick={() => navigate('/server/containers')} />
      <Li title={t('Host')} onClick={() => navigate('/server/host')} />
      {isSheet(sheet) && (!SHEETS[sheet].owner || isOwner) && (
        <Sheet open onOpenChange={(o) => !o && setParams({})} title={SHEETS[sheet].title()}>
          {SHEETS[sheet].body()}
        </Sheet>
      )}
    </Screen>
  )
}

/** Uptime: 60 day bars per site, its incidents, and a copyable incident line (the Android share card). */
export function UptimeScreen() {
  const q = useApi(['uptime', 60], () => agent.uptime(60))
  const [copied, setCopied] = useState<string | null>(null)
  const share = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(text)
    } catch {
      setCopied(null)
    }
  }
  return (
    <Screen title={t('Uptime')} back="/server" sub={q.data ? t('Since {d}', { d: day(q.data.since) }) : undefined}>
      <Load q={q} isEmpty={(d) => !d.services.length} empty={{ title: t('No site is watched yet.'), sub: t('Sites behind Traefik are checked every minute.') }}>
        {(u) =>
          u.services.map((s: Schemas['UptimeService']) => (
            <section key={s.name} className="border-b border-line py-3">
              <div className="flex items-baseline justify-between gap-3">
                <h2 className="text-[15px] font-medium">{s.name}</h2>
                <span className="num text-sm text-muted">{typeof s.uptimePercent === 'number' ? pct(s.uptimePercent, 2) : '-'}</span>
              </div>
              {s.target && <p className="num truncate text-xs text-faint">{s.target}</p>}
              <div className="mt-2">
                <DayBars days={s.days} label={t('{name}: {pct} over {n} days', { name: s.name, pct: typeof s.uptimePercent === 'number' ? pct(s.uptimePercent, 2) : '-', n: s.days.length })} />
              </div>
              {s.incidents.map((i, n) => {
                const text = t('{name} was down {d} on {day} at {time}', { name: s.name, d: duration((i.end ?? unix()) - (i.start ?? unix())), day: day(i.start ?? null), time: clock(i.start ?? null) }) + (i.reason ? ` (${i.reason})` : '')
                return (
                  <div key={n} className="flex items-center justify-between gap-2 text-sm text-muted">
                    <span>{text}</span>
                    <TextBtn onClick={() => void share(text)}>{copied === text ? t('Copied') : t('Copy')}</TextBtn>
                  </div>
                )
              })}
            </section>
          ))
        }
      </Load>
    </Screen>
  )
}

export function Containers() {
  const q = useApi(['containers'], agent.containers, { every: 15_000 })
  return (
    <Screen title={t('Containers')} back="/server" sub={q.data ? t('{n} running', { n: q.data.filter((c) => c.state === 'running').length }) : undefined}>
      <Load q={q} isEmpty={(d) => !d.length} empty={{ title: t('No containers.') }}>
        {(list) =>
          [...list]
            .sort((a, b) => b.memBytes - a.memBytes)
            .map((c) => (
              <Li
                key={c.name}
                tone={c.state !== 'running' ? 'muted' : c.health === 'unhealthy' ? 'signal' : c.restarts > 0 ? 'warn' : 'ok'}
                title={c.name}
                sub={`${c.state === 'running' ? `${pct(c.cpuPercent, 1)} · ${size(c.memBytes)}` : t('Stopped')}${c.restarts ? ` · ${t('{n} restarts', { n: c.restarts })}` : ''}`}
                right={c.health === 'unhealthy' ? <Pill tone="signal">{t('Unhealthy')}</Pill> : undefined}
              />
            ))
        }
      </Load>
    </Screen>
  )
}

export function HostScreen() {
  const q = useApi(['host'], agent.host)
  return (
    <Screen title={t('Host')} back="/server">
      <Load q={q}>
        {(h) => (
          <>
            <Stat label={t('Load')} value={h.load.map((l) => l.toFixed(2)).join(' · ')} />
            <Stat label={t('Network in')} value={`${size(h.netRxBytesPerSec)}/s`} />
            <Stat label={t('Network out')} value={`${size(h.netTxBytesPerSec)}/s`} />
            <Stat label={t('Failed SSH logins, 24 h')} value={count(h.failedSshLogins24h)} />
            <K>{t('Top processes')}</K>
            {h.topProcesses.length === 0 && <Empty title={t('No process data.')} />}
            {h.topProcesses.map((p) => (
              <Stat key={p.name} label={p.name} value={`${pct(p.cpuPercent, 1)} · ${size(p.memBytes)}`} />
            ))}
          </>
        )}
      </Load>
    </Screen>
  )
}
