// Search (Android Search.kt, design/screens.md 1.3): a command palette. It matches the label and keywords in the
// current language and in English; Enter opens the first match. An IP address opens it in the shield.
import { MagnifyingGlass } from '@phosphor-icons/react'
import { Dialog } from 'radix-ui'
import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router'
import { t } from '@/lib/i18n'
import { useSession } from '@/state/session'
import { Li } from '@/ui/kit'

export interface Command {
  label: string
  keywords: string
  to: string
  owner?: boolean
  apps?: boolean
}

export function commands(): Command[] {
  return [
    { label: t('Home'), keywords: 'home pulse accueil', to: '/' },
    { label: t('Apps'), keywords: 'apps projects services deploy projets', to: '/apps', apps: true },
    { label: t('Shield'), keywords: 'shield bans firewall bouclier pare-feu', to: '/shield' },
    { label: t('Who is knocking now'), keywords: 'live attackers attaque', to: '/shield?tab=live' },
    { label: t('Bans'), keywords: 'bans banned bannis', to: '/shield?tab=bans' },
    { label: t('Countries'), keywords: 'map geo countries block pays carte', to: '/shield?tab=map' },
    { label: t('Lockdown'), keywords: 'panic lockdown verrouillage panique', to: '/shield?tab=rules' },
    { label: t('Server'), keywords: 'server serveur machine', to: '/server' },
    { label: t('Updates and reboot'), keywords: 'apt kernel packages reboot paquets noyau redémarrer', to: '/server?sheet=updates' },
    { label: t('Vulnerabilities'), keywords: 'cve trivy scan audit vulnérabilités', to: '/server?sheet=audit' },
    { label: t('Certificates'), keywords: 'ssl tls https expiry certificats', to: '/server?sheet=certs' },
    { label: t('DNS'), keywords: 'dns records enregistrement', to: '/server?sheet=dns' },
    { label: t('Mail'), keywords: 'mail spf dkim dmarc queue', to: '/server?sheet=mail' },
    { label: t('Websites'), keywords: 'traffic web errors sites trafic erreurs', to: '/server?sheet=web' },
    { label: t('Leaked secrets'), keywords: 'leak key token secrets fuite clé', to: '/server?sheet=secrets', owner: true },
    { label: t('Log watch'), keywords: 'logs crash exception plantage', to: '/server?sheet=logs' },
    { label: t('Scheduled jobs'), keywords: 'cron schedule jobs tâches', to: '/server?sheet=jobs' },
    { label: t('Config changes'), keywords: 'watchdog daemon.json diff config', to: '/server?sheet=files' },
    { label: t('Clean Docker'), keywords: 'disk prune images clean disque nettoyer', to: '/server?sheet=disk' },
    { label: t('Uptime'), keywords: 'uptime down outage disponibilité panne', to: '/server/uptime' },
    { label: t('Containers'), keywords: 'containers docker conteneurs', to: '/server/containers' },
    { label: t('Incidents'), keywords: 'incidents alerts alertes panne', to: '/?sheet=alerts' },
    { label: t('Phones'), keywords: 'devices phones approve téléphones appareils', to: '/settings/devices', owner: true },
    { label: t('Activity'), keywords: 'audit activity log activité', to: '/settings/activity', owner: true },
    { label: t('Settings'), keywords: 'settings theme language réglages thème langue', to: '/settings' },
  ]
}

const IP = /^((\d{1,3}\.){3}\d{1,3}|[0-9a-f]*:[0-9a-f:]+)$/i
const fold = (s: string) => s.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase()

export function matchCommands(query: string, list: Command[], max = 8): Command[] {
  const q = fold(query.trim())
  if (!q) return list.slice(0, max)
  const words = q.split(/\s+/)
  return list.filter((c) => words.every((w) => fold(`${c.label} ${c.keywords}`).includes(w))).slice(0, max)
}

export function Search({ open, onOpenChange }: { open: boolean; onOpenChange: (v: boolean) => void }) {
  const navigate = useNavigate()
  const { isOwner, platform } = useSession()
  const [query, setQuery] = useState('')
  const available = useMemo(() => commands().filter((c) => (!c.owner || isOwner) && (!c.apps || platform !== 'none')), [isOwner, platform])
  const ip = IP.test(query.trim()) ? query.trim() : null
  const results = matchCommands(query, available)
  const go = (to: string) => {
    onOpenChange(false)
    setQuery('')
    navigate(to)
  }
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-40 bg-scrim" />
        <Dialog.Content aria-describedby={undefined} className="sheet-in fixed inset-x-0 top-0 z-50 mx-auto w-full max-w-2xl rounded-b-[32px] bg-card px-[22px] pt-[max(env(safe-area-inset-top),16px)] pb-5">
          <Dialog.Title className="sr-only">{t('Search')}</Dialog.Title>
          <form
            onSubmit={(e) => {
              e.preventDefault()
              if (ip) go(`/shield?ip=${encodeURIComponent(ip)}`)
              else if (results[0]) go(results[0].to)
            }}
          >
            <label className="flex min-h-12 items-center gap-2 rounded-full border border-line bg-bg px-4">
              <MagnifyingGlass size={18} className="text-faint" aria-hidden />
              <span className="sr-only">{t('Search')}</span>
              <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder={t('Go to, or an IP address')} maxLength={80} className="w-full bg-transparent text-[15px] outline-none" />
            </label>
          </form>
          <nav aria-label={t('Results')} className="mt-2 max-h-[60dvh] overflow-y-auto">
            {ip && <Li title={t('Look up {ip}', { ip })} onClick={() => go(`/shield?ip=${encodeURIComponent(ip)}`)} />}
            {results.map((c) => (
              <Li key={c.to} title={c.label} onClick={() => go(c.to)} />
            ))}
            {!ip && !results.length && <p className="py-4 text-sm text-muted">{t('Nothing matches.')}</p>}
          </nav>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}
