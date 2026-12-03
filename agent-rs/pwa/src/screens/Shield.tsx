// Shield (Android Shield.kt, ShieldSheets.kt, ShieldMap.kt, ShieldRules.kt): who knocks now, who is banned, where
// they come from, the log (owner), and the rules (lockdown, origin lock, low trust). An IP opens a sheet with ban,
// unban and allow. Members see everything but the owner-only log and cannot act.
import { MagnifyingGlass } from '@phosphor-icons/react'
import { useState } from 'react'
import { useSearchParams } from 'react-router'
import { agent } from '@/api/endpoints'
import { ago, clock, count, flag } from '@/lib/fmt'
import { pick, t } from '@/lib/i18n'
import { useAction, useApi } from '@/state/query'
import { useSession } from '@/state/session'
import { Banner, Btn, Confirm, Empty, ErrorLine, K, Li, Loading, Notice, Pill, Screen, Seg, Sheet, Stat, Tabs, Toggle } from '@/ui/kit'
import { Load } from '@/ui/load'

const SHIELD_KEYS = [['shield'], ['security'], ['live'], ['geo'], ['panic']]

const sourceWord = (s: string | null | undefined): string =>
  ({ ssh: t('SSH'), web: t('Web'), mail: t('Mail'), manual: t('Manual'), crowdsec: 'CrowdSec' })[s ?? ''] ?? (s || '-')

function IpSheet({ ip, onClose }: { ip: string; onClose: () => void }) {
  const { isOwner } = useSession()
  const q = useApi(['shield', 'ip', ip], () => agent.ip(ip))
  const [ownNet, setOwnNet] = useState(false)
  const ban = useAction((v: { permanent: boolean; confirmOwnNetwork?: boolean }) => agent.ban({ ip, duration: v.permanent ? 'permanent' : '24h', confirmPermanent: v.permanent || undefined, confirmOwnNetwork: v.confirmOwnNetwork }), {
    invalidate: SHIELD_KEYS,
    done: () => t('Banned {ip}', { ip }),
  })
  const unban = useAction(() => agent.unban(ip), { invalidate: SHIELD_KEYS, done: () => t('Unbanned {ip}', { ip }) })
  const allow = useAction(() => agent.allow(ip), { invalidate: SHIELD_KEYS, done: () => t('{ip} is always allowed', { ip }) })
  const sameNetwork = ban.error?.message.includes('same network') ?? false
  const busy = ban.isPending || unban.isPending || allow.isPending

  return (
    <Sheet open onOpenChange={(o) => !o && onClose()} title={<span className="num">{ip}</span>}>
      <Load q={q}>
        {(d) => (
          <>
            <div className="flex flex-wrap gap-2">
              {d.banned && <Pill tone="ink">{t('Banned')}</Pill>}
              {d.allowed && <Pill tone="ok">{t('Allowed')}</Pill>}
              {d.probablyYou && <Pill tone="warn">{t('Probably you')}</Pill>}
              {d.country && (
                <Pill>
                  {flag(d.country)} {d.country}
                </Pill>
              )}
            </div>
            {d.banned && (
              <>
                <Stat label={t('Why')} value={pick(d.reason, d.reasonFr) || '-'} />
                <Stat label={t('By')} value={sourceWord(d.source)} />
                {d.bannedAt && <Stat label={t('Since')} value={ago(d.bannedAt)} />}
              </>
            )}
            <Stat label={t('Web requests')} value={count(d.webRequestCount)} />
            {d.evidence.length > 0 && (
              <>
                <K>{t('Evidence')}</K>
                <pre className="num overflow-x-auto rounded-2xl bg-raise p-3 text-xs whitespace-pre-wrap break-all">{d.evidence.slice(0, 10).join('\n')}</pre>
              </>
            )}
            {d.probablyYou && <Banner>{t('This address looks like one of your phones. Banning it can lock you out.')}</Banner>}
            {isOwner && (
              <div className="mt-5 flex flex-col gap-2">
                {d.banned ? (
                  <Btn variant="ink" busy={unban.isPending} disabled={busy} onClick={() => unban.mutate(undefined)}>
                    {t('Unban')}
                  </Btn>
                ) : (
                  <>
                    <Btn variant="ink" busy={ban.isPending} disabled={busy} onClick={() => ban.mutate({ permanent: false, confirmOwnNetwork: ownNet || undefined })}>
                      {t('Ban for 24 h')}
                    </Btn>
                    <Confirm
                      title={t('Ban {ip} for good?', { ip })}
                      body={t('It stays banned until you unban it here.')}
                      confirm={t('Ban for good')}
                      onConfirm={() => ban.mutate({ permanent: true, confirmOwnNetwork: ownNet || undefined })}
                      trigger={(open) => (
                        <Btn disabled={busy} onClick={open}>
                          {t('Ban for good')}
                        </Btn>
                      )}
                    />
                  </>
                )}
                {sameNetwork && !ownNet && (
                  <Notice action={<Btn onClick={() => setOwnNet(true)}>{t('I understand, allow banning it')}</Btn>}>{t('This address is on the same network as one of your phones.')}</Notice>
                )}
                {!d.allowed && (
                  <Confirm
                    title={t('Always allow {ip}?', { ip })}
                    body={t('The shield never bans this address. Use it for your office or home.')}
                    confirm={t('Always allow')}
                    danger={false}
                    onConfirm={() => allow.mutate(undefined)}
                    trigger={(open) => (
                      <Btn disabled={busy} onClick={open}>
                        {t('Always allow')}
                      </Btn>
                    )}
                  />
                )}
              </div>
            )}
          </>
        )}
      </Load>
    </Sheet>
  )
}

/** What the scanners looked for this week (Android: probe categories under the live list). */
function Probes() {
  const q = useApi(['shield', 'probes'], () => agent.probes(7))
  const p = q.data
  if (!p || p.total === 0) return null
  return (
    <>
      <K>{t('What they look for (7 days)')}</K>
      {p.exposedCount > 0 && <Notice>{t('{n} paths answered a scanner. Check that they are meant to be public.', { n: p.exposedCount })}</Notice>}
      {p.categories.map((c) => (
        <Li key={c.id} title={pick(c.nameEn, c.nameFr)} sub={[t('{n} addresses', { n: count(c.ips) }), c.topPaths[0]?.path].filter(Boolean).join(' · ')} right={count(c.hits)} />
      ))}
      {p.categories.flatMap((c) =>
        c.exposed.map((e) => (
          <Li key={`${c.id}-${e.host}-${e.path}`} tone="signal" title={<span className="num">{`${e.host}${e.path}`}</span>} sub={`HTTP ${e.status} · ${ago(e.lastAt)}`} right={pick(c.nameEn, c.nameFr)} />
        )),
      )}
    </>
  )
}

function LiveTab({ open }: { open: (ip: string) => void }) {
  const q = useApi(['live'], agent.live, { every: 10_000 })
  return (
    <>
      <Load q={q} isEmpty={(d) => d.length === 0} empty={{ title: t('Nobody is knocking right now.'), sub: t('Addresses that probe your sites show up here.') }}>
        {(list) =>
          list.map((a) => (
            <Li
              key={a.ip}
              title={
                <span className="num">
                  {flag(a.country)} {a.ip}
                </span>
              }
              sub={`${a.host || '-'} · ${t('{n} requests', { n: count(a.hits) })}${a.probes ? ` · ${t('{n} probes', { n: a.probes })}` : ''}`}
              tone={a.banned ? 'muted' : a.probes ? 'warn' : undefined}
              right={a.banned ? t('Banned') : ago(a.lastSeen)}
              onClick={() => open(a.ip)}
            />
          ))
        }
      </Load>
      <Probes />
    </>
  )
}

function BansTab({ open }: { open: (ip: string) => void }) {
  const q = useApi(['shield'], agent.shield, { every: 30_000 })
  return (
    <Load q={q}>
      {(s) => (
        <>
          <div className="grid grid-cols-4 gap-2 py-2 text-center">
            {(['ssh', 'web', 'mail', 'manual'] as const).map((k) => (
              <div key={k}>
                <p className="num text-xl">{s.bySource[k]}</p>
                <p className="text-xs text-muted">{sourceWord(k)}</p>
              </div>
            ))}
          </div>
          <K>{t('Recent bans')}</K>
          {s.recent.length === 0 && <Empty title={t('No bans.')} sub={t('The shield bans addresses that attack the server.')} />}
          {s.recent.map((b) => (
            <Li
              key={b.ip}
              title={
                <span className="num">
                  {flag(b.country)} {b.ip}
                </span>
              }
              sub={`${sourceWord(b.source)} · ${pick(b.reason, b.reasonFr)}`}
              right={ago(b.bannedAt)}
              onClick={() => open(b.ip)}
            />
          ))}
          {s.allowed.length > 0 && (
            <>
              <K>{t('Always allowed')}</K>
              {s.allowed.map((a) => (
                <Li key={`${a.label}-${a.detail}`} title={a.label} sub={<span className="num">{a.detail}</span>} />
              ))}
            </>
          )}
        </>
      )}
    </Load>
  )
}

function MapTab() {
  const { isOwner } = useSession()
  const q = useApi(['geo'], agent.geo)
  const block = useAction((v: { countries: string[]; continents: string[] }) => agent.geoBlock(v.countries, v.continents), { invalidate: [['geo'], ['security']], done: () => t('Country blocks updated') })
  return (
    <Load q={q}>
      {(g) => {
        const blockedContinents = g.continents.filter((c) => c.blocked).map((c) => c.name)
        const toggle = (code: string, on: boolean) => block.mutate({ countries: on ? [...g.blockedCountries, code] : g.blockedCountries.filter((c) => c !== code), continents: blockedContinents })
        const countries = [...g.countries].sort((a, b) => b.bans + b.attempts24h - (a.bans + a.attempts24h))
        return (
          <>
            <Stat label={t('Bans')} value={count(g.totalBans)} />
            <Stat label={t('Blocked countries')} value={g.blockedCountries.length ? g.blockedCountries.map((c) => `${flag(c)} ${c}`).join('  ') : t('None')} />
            {!g.zonesLoaded && <Banner>{t('The country lists are not loaded on the server yet.')}</Banner>}
            <K>{t('Countries')}</K>
            {countries.map((c) =>
              isOwner ? (
                <Toggle
                  key={c.code}
                  checked={c.blocked}
                  disabled={c.protected || block.isPending}
                  onChange={(on) => toggle(c.code, on)}
                  label={`${flag(c.code)} ${c.name}`}
                  sub={c.protected ? t('Your country, always allowed') : t('{bans} bans · {n} attempts in 24 h', { bans: c.bans, n: c.attempts24h })}
                />
              ) : (
                <Li key={c.code} title={`${flag(c.code)} ${c.name}`} sub={t('{bans} bans · {n} attempts in 24 h', { bans: c.bans, n: c.attempts24h })} right={c.blocked ? t('Blocked') : undefined} />
              ),
            )}
          </>
        )
      }}
    </Load>
  )
}

function LogTab({ open }: { open: (ip: string) => void }) {
  const q = useApi(['security', 'log'], agent.securityLog)
  return (
    <Load q={q} isEmpty={(d) => d.length === 0} empty={{ title: t('Nothing in the log.') }}>
      {(list) =>
        list.map((e, i) => (
          <Li
            key={`${e.at}-${e.ip}-${i}`}
            title={
              <span className="num">
                {flag(e.country)} {e.ip}
              </span>
            }
            sub={`${sourceWord(e.source)} · ${e.what}${e.count > 1 ? ` ×${e.count}` : ''}${e.by ? ` · ${e.by}` : ''}`}
            right={clock(e.at)}
            onClick={() => open(e.ip)}
          />
        ))
      }
    </Load>
  )
}

const LOCKDOWN = [
  { value: '15', label: '15 min' },
  { value: '60', label: '1 h' },
  { value: '240', label: '4 h' },
]

function RulesTab() {
  const { isOwner } = useSession()
  const panic = useApi(['panic'], agent.panic, { every: 15_000 })
  const sec = useApi(['security'], agent.security)
  const [minutes, setMinutes] = useState('60')
  const setPanic = useAction((m: number) => agent.setPanic(m), {
    invalidate: SHIELD_KEYS,
    done: (r) => (r.active ? t('Lockdown is on until {time}. It ends by itself.', { time: clock(r.until ?? null) }) : t('Lockdown ended. Every country can reach the server again.')),
  })
  const origin = useAction((on: boolean) => agent.originLock(on), { invalidate: [['security']] })
  const lowTrust = useAction((on: boolean) => agent.lowTrust(on), { invalidate: [['security']] })
  const p = panic.data
  return (
    <>
      <K>{t('Lockdown')}</K>
      {panic.isPending && <Loading />}
      {panic.error && <ErrorLine error={panic.error} onRetry={() => void panic.refetch()} />}
      {p?.active ? (
        <>
          <Notice>{t('Lockdown is on until {time}. It ends by itself.', { time: clock(p.until ?? null) })}</Notice>
          {isOwner && (
            <Btn variant="ink" busy={setPanic.isPending} onClick={() => setPanic.mutate(0)}>
              {t('End now')}
            </Btn>
          )}
        </>
      ) : (
        p && (
          <>
            <p className="pb-3 text-[15px] text-muted">{t('Lockdown closes the server to everyone but this phone for a while. Use it during an attack.')}</p>
            {isOwner && (
              <>
                <Seg label={t('Lockdown length')} value={minutes} onChange={setMinutes} options={LOCKDOWN} />
                <Confirm
                  title={t('Lock the server down?')}
                  body={t('For {d}, only your phone can reach the server. Your sites are closed to visitors. It ends by itself.', { d: LOCKDOWN.find((o) => o.value === minutes)?.label ?? '' })}
                  confirm={t('Lock down')}
                  onConfirm={() => setPanic.mutate(Number(minutes))}
                  trigger={(open) => (
                    <Btn variant="danger" className="mt-3" busy={setPanic.isPending} onClick={open}>
                      {t('Lock down')}
                    </Btn>
                  )}
                />
              </>
            )}
          </>
        )
      )}
      <K>{t('Rules')}</K>
      <Load q={sec}>
        {(s) => (
          <>
            <Toggle
              checked={s.originLock.wanted ?? false}
              disabled={!isOwner || origin.isPending}
              onChange={(on) => origin.mutate(on)}
              label={t('Origin lock')}
              sub={s.originLock.error ?? t('Only Cloudflare can reach your sites directly.')}
            />
            <Toggle
              checked={s.lowTrust.wanted ?? false}
              disabled={!isOwner || lowTrust.isPending}
              onChange={(on) => lowTrust.mutate(on)}
              label={t('Strict with risky networks')}
              sub={s.lowTrust.error ?? t('Bans faster from hosting networks and countries that attack often.')}
            />
            <Stat label={t('SSH lock')} value={s.sshLock.active ? t('On') : t('Off')} tone={s.sshLock.active ? 'ok' : 'warn'} />
            <Stat label="fail2ban" value={s.fail2ban.error ?? t('{n} jails', { n: s.fail2ban.jails.length })} />
            <Stat label="CrowdSec" value={s.crowdsec.installed ? t('On') : t('Not installed')} />
            {s.exposure.ports.filter((x) => !x.restricted).length > 0 && (
              <>
                <K>{t('Open ports')}</K>
                {s.exposure.ports
                  .filter((x) => !x.restricted)
                  .map((x) => (
                    <Stat key={`${x.port}-${x.proto}-${x.bind}`} label={`${x.port}${x.portEnd !== x.port ? `-${x.portEnd}` : ''}/${x.proto}`} value={x.owner} tone="warn" />
                  ))}
              </>
            )}
          </>
        )}
      </Load>
    </>
  )
}

export function Shield() {
  const { isOwner } = useSession()
  const [params, setParams] = useSearchParams()
  const [lookup, setLookup] = useState('')
  const shield = useApi(['shield'], agent.shield, { every: 30_000 })
  const tab = params.get('tab') ?? 'live'
  const ip = params.get('ip')
  const set = (next: Record<string, string | null>) => {
    const p = new URLSearchParams(params)
    for (const [k, v] of Object.entries(next)) {
      if (v === null) p.delete(k)
      else p.set(k, v)
    }
    setParams(p, { replace: true })
  }
  const open = (address: string) => set({ ip: address })
  const tabs = [
    { value: 'live', label: t('Live'), content: <LiveTab open={open} /> },
    { value: 'bans', label: t('Bans'), content: <BansTab open={open} /> },
    { value: 'map', label: t('Map'), content: <MapTab /> },
    ...(isOwner ? [{ value: 'log', label: t('Log'), content: <LogTab open={open} /> }] : []),
    { value: 'rules', label: t('Rules'), content: <RulesTab /> },
  ]
  return (
    <Screen title={t('Shield')} sub={shield.data ? t('{n} addresses banned', { n: count(shield.data.total) }) : undefined}>
      <form
        className="mb-3 flex gap-2"
        onSubmit={(e) => {
          e.preventDefault()
          const v = lookup.trim()
          if (v) open(v)
        }}
      >
        <label className="flex min-h-12 flex-1 items-center gap-2 rounded-full border border-line bg-card px-4">
          <MagnifyingGlass size={18} className="text-faint" aria-hidden />
          <span className="sr-only">{t('Look up an IP address')}</span>
          <input value={lookup} onChange={(e) => setLookup(e.target.value)} placeholder={t('Look up an IP address')} inputMode="text" autoCapitalize="off" spellCheck={false} maxLength={64} className="num w-full bg-transparent text-[15px] outline-none" />
        </label>
      </form>
      <Tabs label={t('Shield')} value={tabs.some((x) => x.value === tab) ? tab : 'live'} onChange={(v) => set({ tab: v })} tabs={tabs} />
      {ip && <IpSheet key={ip} ip={ip} onClose={() => set({ ip: null })} />}
    </Screen>
  )
}
