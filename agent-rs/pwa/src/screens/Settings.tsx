// Settings (Android Settings.kt, SettingsDevices.kt): look, language, platform, phones (owner), activity (owner),
// and forgetting this server. Devices: approve or deny a waiting phone after comparing its code, remove a phone.
import { useNavigate } from 'react-router'
import { agent } from '@/api/endpoints'
import type { PlatformId } from '@/api/platform'
import { ago, dateTime, flag } from '@/lib/fmt'
import { setLang, t, useLang, type Lang } from '@/lib/i18n'
import { useAction, useApi } from '@/state/query'
import { useSession } from '@/state/session'
import { setTheme, useTheme, type Theme } from '@/state/theme'
import { Banner, Btn, Confirm, K, Li, Notice, Pill, Screen, Seg, Stat } from '@/ui/kit'
import { Load } from '@/ui/load'

export function Settings() {
  const { session, isOwner, platform, setPlatform, unpair } = useSession()
  const navigate = useNavigate()
  const theme = useTheme()
  const lang = useLang()
  const health = useApi(['health'], agent.health)
  return (
    <Screen title={t('Settings')} back="/">
      <K>{t('This phone')}</K>
      <Stat label={t('Name')} value={session?.name ?? '-'} />
      <Stat label={t('Role')} value={isOwner ? t('Owner') : t('Member')} />
      {!isOwner && <Banner>{t('A member phone sees everything but cannot change the shield, the server or other phones.')}</Banner>}

      <K>{t('Look')}</K>
      <Seg<Theme>
        label={t('Theme')}
        value={theme}
        onChange={setTheme}
        options={[
          { value: 'system', label: t('System') },
          { value: 'light', label: t('Light') },
          { value: 'dark', label: t('Dark') },
        ]}
      />
      <div className="mt-2">
        <Seg<Lang>
          label={t('Language')}
          value={lang}
          onChange={setLang}
          options={[
            { value: 'en', label: 'English' },
            { value: 'fr', label: 'Français' },
          ]}
        />
      </div>

      <K>{t('Apps platform')}</K>
      <Seg<PlatformId>
        label={t('Platform')}
        value={platform ?? 'none'}
        onChange={setPlatform}
        options={[
          { value: 'dokploy', label: 'Dokploy' },
          { value: 'coolify', label: 'Coolify' },
          { value: 'none', label: t('None') },
        ]}
      />

      {isOwner && (
        <>
          <K>{t('Owner')}</K>
          <Li title={t('Phones')} sub={t('Approve, remove, recent logins')} onClick={() => navigate('/settings/devices')} />
          <Li title={t('Activity')} sub={t('Who did what on the server')} onClick={() => navigate('/settings/activity')} />
        </>
      )}

      <K>{t('Server')}</K>
      <Stat label={t('Agent version')} value={health.data?.version ?? '-'} />
      <Confirm
        title={t('Forget this server?')}
        body={t('This phone loses access. To come back, pair it again (the owner approves it).')}
        confirm={t('Forget this server')}
        onConfirm={() => void unpair()}
        trigger={(open) => (
          <Btn variant="plain" className="mt-4 text-bad" onClick={open}>
            {t('Forget this server')}
          </Btn>
        )}
      />
    </Screen>
  )
}

export function Devices() {
  const { session, isOwner } = useSession()
  const q = useApi(['devices'], agent.devices, { every: 10_000, enabled: isOwner })
  const logins = useApi(['logins'], agent.logins, { enabled: isOwner })
  const act = useAction((v: { action: 'approve' | 'deny' | 'revoke'; requestId?: string; deviceId?: string; name: string }) => agent.deviceAction(v.action, { requestId: v.requestId, deviceId: v.deviceId }), {
    invalidate: [['devices']],
    done: (_, v) => ({ approve: t('{name} can now use Helm', { name: v.name }), deny: t('Request declined'), revoke: t('{name} was removed', { name: v.name }) })[v.action],
  })
  if (!isOwner) {
    return (
      <Screen title={t('Phones')} back="/settings">
        <Banner>{t('Only the owner phone can see this.')}</Banner>
      </Screen>
    )
  }
  return (
    <Screen title={t('Phones')} back="/settings">
      <Load q={q}>
        {(d) => (
          <>
            {d.pending.map((p) => (
              <Notice
                key={p.requestId}
                action={
                  <div className="flex flex-col gap-2">
                    <Confirm
                      title={t('Approve {name}?', { name: p.deviceName || t('this phone') })}
                      body={t('Approve only if this code is identical on the new phone: {code}', { code: p.fingerprint })}
                      confirm={t('Approve')}
                      danger={false}
                      onConfirm={() => act.mutate({ action: 'approve', requestId: p.requestId, name: p.deviceName || t('The phone') })}
                      trigger={(open) => (
                        <Btn variant="signal" disabled={act.isPending} onClick={open}>
                          {t('Approve')}
                        </Btn>
                      )}
                    />
                    <Btn disabled={act.isPending} onClick={() => act.mutate({ action: 'deny', requestId: p.requestId, name: p.deviceName || '' })}>
                      {t('Decline')}
                    </Btn>
                  </div>
                }
              >
                <p className="font-medium">{t('{name} asks for root access', { name: p.deviceName || t('A phone') })}</p>
                <p className="num mt-1 text-2xl tracking-wider">{p.fingerprint}</p>
                <p className="mt-1 text-sm text-muted">
                  {[p.ip, p.requestedAt ? ago(p.requestedAt) : null].filter(Boolean).join(' · ')}
                </p>
              </Notice>
            ))}
            <K>{t('Paired phones')}</K>
            {d.devices.map((dev) => {
              const me = dev.deviceId === session?.deviceId
              return (
                <div key={dev.deviceId} className="flex items-center gap-2 border-b border-line">
                  <div className="min-w-0 flex-1">
                    <Li title={<span>{dev.name || t('Phone')}</span>} sub={[dev.role === 'owner' ? t('Owner') : t('Member'), dev.lastSeenAt ? t('seen {ago}', { ago: ago(dev.lastSeenAt) }) : null, dev.lastIp].filter(Boolean).join(' · ')} right={me ? <Pill tone="ok">{t('This phone')}</Pill> : undefined} />
                  </div>
                  {!me && (
                    <Confirm
                      title={t('Remove {name}?', { name: dev.name || t('this phone') })}
                      body={t('It loses access at once. It can ask again later.')}
                      confirm={t('Remove')}
                      onConfirm={() => act.mutate({ action: 'revoke', deviceId: dev.deviceId, name: dev.name || t('The phone') })}
                      trigger={(open) => (
                        <button type="button" onClick={open} className="min-h-12 shrink-0 rounded-full px-3 text-sm font-semibold text-bad">
                          {t('Remove')}
                        </button>
                      )}
                    />
                  )}
                </div>
              )
            })}
          </>
        )}
      </Load>
      <K>{t('Recent logins on the server')}</K>
      <Load q={logins} isEmpty={(d) => !d.length} empty={{ title: t('No login recorded.') }}>
        {(list) =>
          list.map((l, i) => (
            <Li key={`${l.at}-${l.ip}-${i}`} title={`${l.user ?? '-'} · ${l.method}`} sub={<span className="num">{`${flag(l.country)} ${l.ip ?? '-'}${l.count > 1 ? ` ×${l.count}` : ''}`}</span>} right={l.at ? ago(l.at) : undefined} />
          ))
        }
      </Load>
    </Screen>
  )
}

const actionWord = (a: string): string =>
  ({
    manual_ban: t('Banned'),
    unban: t('Unbanned'),
    allow: t('Allowed'),
    auth_failed: t('Refused signature'),
    claimed: t('Became the owner'),
    device_approved: t('Approved a phone'),
    device_denied: t('Declined a phone'),
    device_revoked: t('Removed a phone'),
    panic_on: t('Lockdown on'),
    panic_off: t('Lockdown off'),
    disk_clean: t('Cleaned the disk'),
    sql_query: t('Ran a query'),
  })[a] ?? a

export function Activity() {
  const { isOwner } = useSession()
  const q = useApi(['audit'], () => agent.audit(200), { enabled: isOwner })
  return (
    <Screen title={t('Activity')} back="/settings">
      {!isOwner ? (
        <Banner>{t('Only the owner phone can see this.')}</Banner>
      ) : (
        <Load q={q} isEmpty={(d) => !d.length} empty={{ title: t('Nothing yet.') }}>
          {(rows) =>
            rows.map((r, i) => (
              <Li key={`${r.at}-${i}`} tone={r.action === 'auth_failed' ? 'warn' : undefined} title={`${r.deviceName && r.deviceName !== '-' ? `${r.deviceName}: ` : ''}${actionWord(r.action ?? '')}`} sub={<span className="num">{[r.detail, r.ip].filter(Boolean).join(' · ')}</span>} right={r.at ? dateTime(r.at) : undefined} />
            ))
          }
        </Load>
      )}
    </Screen>
  )
}
