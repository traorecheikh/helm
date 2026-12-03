import { House, MagnifyingGlass, Rocket, ShieldCheck, HardDrives } from '@phosphor-icons/react'
import { NavLink } from 'react-router'
import { t } from '@/lib/i18n'
import { cn } from '@/lib/utils'
import { useSession } from '@/state/session'

/** Dock: card bar, line border, signal pill for the current tab, faint icons otherwise. */
export function Dock({ onSearch }: { onSearch: () => void }) {
  const { platform } = useSession()
  const items = [
    { to: '/', label: t('Home'), icon: House, end: true },
    ...(platform !== 'none' ? [{ to: '/apps', label: t('Apps'), icon: Rocket, end: false }] : []),
    { to: '/shield', label: t('Shield'), icon: ShieldCheck, end: false },
    { to: '/server', label: t('Server'), icon: HardDrives, end: false },
  ]
  return (
    <nav aria-label={t('Main')} className="fixed inset-x-0 bottom-0 z-30 flex justify-center px-4 pb-[max(env(safe-area-inset-bottom),12px)]">
      <div className="flex items-center gap-1 rounded-full border border-line bg-card p-1.5 shadow-lg">
        {items.map(({ to, label, icon: Icon, end }) => (
          <NavLink
            key={to}
            to={to}
            end={end}
            aria-label={label}
            className={({ isActive }) => cn('flex min-h-12 items-center gap-2 rounded-full px-4 text-sm font-semibold', isActive ? 'bg-signal text-signal-ink' : 'text-faint')}
          >
            {({ isActive }) => (
              <>
                <Icon size={22} weight={isActive ? 'fill' : 'regular'} aria-hidden />
                {isActive && <span>{label}</span>}
              </>
            )}
          </NavLink>
        ))}
        <button type="button" onClick={onSearch} aria-label={t('Search')} className="flex size-12 items-center justify-center rounded-full bg-accent text-[#1C1319]">
          <MagnifyingGlass size={22} weight="bold" aria-hidden />
        </button>
      </div>
    </nav>
  )
}
