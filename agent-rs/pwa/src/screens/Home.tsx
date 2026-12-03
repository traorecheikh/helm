// Home (Android Home.kt + HomeSheets.kt): one sentence on the state, what needs you (pending phones, services
// down, reboot, full disk, lockdown), the live pulse of the machine, and the latest events.
import { Bell, GearSix } from '@phosphor-icons/react'
import { useSearchParams } from 'react-router'
import { useNavigate } from 'react-router'
import type { Schemas } from '@/api/client'
import { agent } from '@/api/endpoints'
import { ago, clock, duration, pct, size } from '@/lib/fmt'
import { pick, t } from '@/lib/i18n'
import { useLive, type LiveEvent } from '@/state/live'
import { useApi } from '@/state/query'
import { useSession } from '@/state/session'
import { Banner, Btn, Dot, ErrorLine, K, Li, Loading, Meter, Notice, Screen, Sheet, Spark, type Tone } from '@/ui/kit'

export interface Problem {
  id: string
  tone: Tone
  text: string
  href: string
}

/** What needs the owner, most urgent first (design/screens.md 1.2): pure, so it is tested on its own. */
export function problems(input: {
  stats?: Schemas['Stats']
  uptime?: Schemas['Uptime']
  host?: Schemas['Host']
  panic?: Schemas['PanicState']
  devices?: Schemas['Devices']
}): Problem[] {
  const out: Problem[] = []
  for (const p of input.devices?.pending ?? []) {
    out.push({ id: `pair-${p.requestId}`, tone: 'signal', text: t('{name} asks to join. Code {code}', { name: p.deviceName || t('A phone'), code: p.fingerprint }), href: '/settings/devices' })
  }
  for (const s of input.uptime?.services ?? []) {
    if (s.current && s.current !== 'up') out.push({ id: `down-${s.name}`, tone: 'signal', text: t('{name} is down', { name: s.name }), href: '/server/uptime' })
  }
  if (input.panic?.active) out.push({ id: 'panic', tone: 'signal', text: t('Lockdown is on until {time}. It ends by itself.', { time: clock(input.panic.until ?? null) }), href: '/shield?tab=rules' })
  const s = input.stats
  if (s && s.diskTotalBytes > 0) {
    const used = s.diskUsedBytes / s.diskTotalBytes
    if (used >= 0.8) out.push({ id: 'disk', tone: used >= 0.9 ? 'signal' : 'warn', text: t('The disk is {pct} full', { pct: pct(used * 100) }), href: '/server?sheet=disk' })
  }
  if (s && s.memTotalBytes > 0) {
    const used = s.memUsedBytes / s.memTotalBytes
    if (used >= 0.9) out.push({ id: 'mem', tone: 'warn', text: t('Memory is {pct} used', { pct: pct(used * 100) }), href: '/server/host' })
  }
  if (input.host?.rebootRequired) out.push({ id: 'reboot', tone: 'warn', text: t('Reboot required to finish updates. Nothing is broken; pick a quiet moment.'), href: '/server?sheet=updates' })
  return out
}

/** The bilingual title of an event, or a plain description of it. */
export function eventTitle(e: LiveEvent): string {
  const title = pick(e.title, e.titleFr)
  if (title) return title
  if (e.type === 'ban' && typeof e.ip === 'string') return t('Banned {ip}', { ip: e.ip })
  return e.kind ?? e.type
}

function eventTone(e: LiveEvent): Tone {
  const kind = e.kind ?? ''
  if (['service_down', 'container_died', 'oom', 'deploy_failed', 'vuln_critical', 'secret_leak', 'pair_request'].includes(kind)) return 'signal'
  if (['unhealthy', 'disk_high', 'reboot_required', 'docker_restarted'].includes(kind)) return 'warn'
  if (['service_up', 'deploy_done', 'panic_off', 'updates_done'].includes(kind)) return 'ok'
  return 'muted'
}

function Incidents() {
  const q = useApi(['incidents', 30], () => agent.incidents(30))
  if (q.isPending) return <Loading />
  if (q.error) return <ErrorLine error={q.error} onRetry={() => void q.refetch()} />
  if (!q.data.length) return <p className="py-4 text-[15px] text-muted">{t('No incidents in the last 30 days.')}</p>
  return (
    <>
      {q.data.map((i) => (
        <div key={i.id} className="border-b border-line py-3">
          <p className="text-[15px] font-medium">{i.services.join(', ') || t('Server')}</p>
          <p className="num text-sm text-muted">
            {clock(i.start)} · {i.end ? t('down {d}', { d: duration(i.durationSec) }) : t('still down')}
          </p>
          <ul className="mt-1 text-sm text-muted">
            {i.timeline.map((s) => (
              <li key={`${s.at}-${s.kind}`}>
                <span className="num">{clock(s.at)}</span> {pick(s.title, s.titleFr)}
              </li>
            ))}
          </ul>
        </div>
      ))}
    </>
  )
}

export function Home() {
  const { isOwner } = useSession()
  const navigate = useNavigate()
  const [params, setParams] = useSearchParams()
  const live = useLive()
  const stats = useApi(['stats'], agent.stats, { every: 15_000 })
  const uptime = useApi(['uptime', 60], () => agent.uptime(60))
  const host = useApi(['host'], agent.host)
  const panic = useApi(['panic'], agent.panic)
  const devices = useApi(['devices'], agent.devices, { enabled: isOwner })
  const history = useApi(['events-history'], () => agent.history(30))

  const list = problems({ stats: stats.data, uptime: uptime.data, host: host.data, panic: panic.data, devices: isOwner ? devices.data : undefined })
  const s = stats.data
  const events = mergeEvents(live.events, history.data ?? [])
  const sheet = params.get('sheet')

  return (
    <Screen
      title={s?.hostname ?? t('Home')}
      sub={s ? t('Up {d}', { d: duration(s.uptimeSeconds) }) : undefined}
      actions={
        <>
          <button type="button" aria-label={t('Incidents')} onClick={() => setParams({ sheet: 'alerts' })} className="flex size-12 items-center justify-center rounded-full bg-raise">
            <Bell size={22} aria-hidden />
          </button>
          <button type="button" aria-label={t('Settings')} onClick={() => navigate('/settings')} className="flex size-12 items-center justify-center rounded-full bg-raise">
            <GearSix size={22} aria-hidden />
          </button>
        </>
      }
    >
      {stats.isPending && <Loading />}
      {stats.error && <ErrorLine error={stats.error} onRetry={() => void stats.refetch()} />}
      {s && !list.length && <p className="text-xl font-semibold">{t('All running. Nothing needs you right now.')}</p>}
      {list.map((p) => (
        <Notice key={p.id} action={<Btn variant={p.tone === 'signal' ? 'signal' : 'plain'} onClick={() => navigate(p.href)}>{t('Open')}</Btn>}>
          {p.text}
        </Notice>
      ))}

      {s && (
        <>
          <K>{t('Pulse')}</K>
          <Meter label={t('CPU')} value={s.cpuPercent / 100} detail={`${pct(s.cpuPercent)} · ${s.cpuCount} ${t('cores')}`} />
          <Meter label={t('Memory')} value={s.memTotalBytes ? s.memUsedBytes / s.memTotalBytes : 0} detail={`${size(s.memUsedBytes)} / ${size(s.memTotalBytes)}`} />
          {s.memHistory.length > 1 && <Spark points={s.memHistory.map((p) => p.usedPercent)} max={100} label={t('Memory over the last hours, now {pct}', { pct: pct(s.memHistory.at(-1)?.usedPercent ?? 0) })} />}
          <Meter label={t('Disk')} value={s.diskTotalBytes ? s.diskUsedBytes / s.diskTotalBytes : 0} detail={`${size(s.diskUsedBytes)} / ${size(s.diskTotalBytes)}`} />
          {typeof s.diskFullInDays === 'number' && s.diskFullInDays < 365 && <p className="text-sm text-muted">{t('At this pace the disk is full in {d} days.', { d: Math.round(s.diskFullInDays) })}</p>}
        </>
      )}

      {uptime.data && uptime.data.services.length > 0 && (
        <>
          <K>{t('Sites')}</K>
          {uptime.data.services.map((u) => (
            <Li key={u.name} title={u.name} tone={u.current === 'up' ? 'ok' : u.current ? 'signal' : 'muted'} sub={u.current === 'up' ? t('Up') : u.current ? t('Down') : t('Not checked yet')} right={typeof u.uptimePercent === 'number' ? pct(u.uptimePercent, 2) : undefined} href="/server/uptime" />
          ))}
        </>
      )}

      <K>
        <span className="flex items-center gap-2">
          {t('Latest')}
          <Dot tone={live.state === 'open' ? 'ok' : 'muted'} pulse={live.state === 'open'} label={live.state === 'open' ? t('Live') : t('Not live')} />
        </span>
      </K>
      {history.error && <ErrorLine error={history.error} onRetry={() => void history.refetch()} />}
      {!events.length && history.data && <Banner>{t('Nothing happened recently.')}</Banner>}
      {events.slice(0, 12).map((e) => (
        <Li key={e.id || `${e.type}-${e.at}`} tone={eventTone(e)} title={eventTitle(e)} sub={pick(e.message, e.messageFr) || undefined} right={ago(e.at)} href={e.type === 'ban' && typeof e.ip === 'string' ? `/shield?ip=${encodeURIComponent(e.ip)}` : undefined} />
      ))}

      <Sheet open={sheet === 'alerts'} onOpenChange={(o) => !o && setParams({})} title={t('Incidents')}>
        <Incidents />
      </Sheet>
    </Screen>
  )
}

/** Live events first, then the history, without duplicates (same id). */
export function mergeEvents(live: LiveEvent[], history: Schemas['EventDoc'][]): LiveEvent[] {
  const seen = new Set<string>()
  const out: LiveEvent[] = []
  for (const e of [...live, ...(history as LiveEvent[])]) {
    const key = e.id || `${e.type}-${e.at}-${e.title ?? ''}`
    if (seen.has(key)) continue
    seen.add(key)
    out.push(e)
  }
  return out.sort((a, b) => b.at - a.at)
}
