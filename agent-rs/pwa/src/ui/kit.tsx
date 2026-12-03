// Shared pieces, after the Android components (Basics, Controls, Overlays): no cards, K labels, hairlines and space;
// signal only for "needs you now", warn for "watch it", ok for "back to normal".
import { ArrowLeft, CaretRight, WarningCircle } from '@phosphor-icons/react'
import { AlertDialog, Dialog, Switch, Tabs as RTabs } from 'radix-ui'
import { useState, type ButtonHTMLAttributes, type ReactNode } from 'react'
import { useNavigate } from 'react-router'
import type { ApiError } from '@/api/client'
import { t } from '@/lib/i18n'
import { cn } from '@/lib/utils'

export type Tone = 'ink' | 'signal' | 'warn' | 'ok' | 'muted'
const toneText: Record<Tone, string> = { ink: 'text-ink', signal: 'text-signal', warn: 'text-warn', ok: 'text-ok', muted: 'text-muted' }
const toneBg: Record<Tone, string> = { ink: 'bg-ink', signal: 'bg-signal', warn: 'bg-warn', ok: 'bg-ok', muted: 'bg-faint' }

export function Screen({ title, sub, back, actions, children }: { title: ReactNode; sub?: ReactNode; back?: string | true; actions?: ReactNode; children: ReactNode }) {
  const navigate = useNavigate()
  return (
    <main className="mx-auto w-full max-w-2xl px-[22px] pt-[max(env(safe-area-inset-top),16px)] pb-32">
      {back && (
        <button
          type="button"
          onClick={() => (back === true ? navigate(-1) : navigate(back))}
          className="-ml-2 flex min-h-12 items-center gap-2 rounded-full px-2 text-muted"
        >
          <ArrowLeft size={20} aria-hidden />
          {t('Back')}
        </button>
      )}
      <div className="mt-1 flex items-start justify-between gap-3">
        <h1 className="text-[32px] leading-tight font-bold tracking-tight">{title}</h1>
        {actions && <div className="flex shrink-0 items-center gap-2 pt-1">{actions}</div>}
      </div>
      {sub && <p className="num mt-1 text-sm text-muted">{sub}</p>}
      <div className="mt-4">{children}</div>
    </main>
  )
}

export function K({ children, className }: { children: ReactNode; className?: string }) {
  return <h2 className={cn('num mt-[18px] mb-1 text-[11px] font-medium tracking-wider text-faint uppercase', className)}>{children}</h2>
}

export const Rule = () => <hr className="my-4 border-line" />

export function Dot({ tone, pulse, label }: { tone: Tone; pulse?: boolean; label?: string }) {
  return <span role={label ? 'img' : undefined} aria-label={label} aria-hidden={label ? undefined : true} className={cn('inline-block size-2.5 shrink-0 rounded-full', toneBg[tone], pulse && 'live-dot')} />
}

/** A list row: 56 px minimum, hairline under, optional marker and trailing value. */
export function Li({ title, sub, right, tone, onClick, href, icon }: { title: ReactNode; sub?: ReactNode; right?: ReactNode; tone?: Tone; onClick?: () => void; href?: string; icon?: ReactNode }) {
  const navigate = useNavigate()
  const go = onClick ?? (href ? () => navigate(href) : undefined)
  const body = (
    <>
      {icon && <span className="flex size-10 shrink-0 items-center justify-center rounded-full bg-raise text-ink">{icon}</span>}
      {tone && <Dot tone={tone} />}
      <span className="min-w-0 flex-1 text-left">
        <span className="block truncate text-[15px] font-medium">{title}</span>{' '}
        {sub && <span className="line-clamp-2 block text-sm text-muted">{sub}</span>}
      </span>
      {right !== undefined && <span className="num shrink-0 text-sm text-muted">{right}</span>}
      {go && <CaretRight size={16} className="shrink-0 text-faint" aria-hidden />}
    </>
  )
  const cls = 'flex min-h-14 w-full items-center gap-3 border-b border-line py-[13px]'
  return go ? (
    <button type="button" onClick={go} className={cls}>
      {body}
    </button>
  ) : (
    <div className={cls}>{body}</div>
  )
}

export function Stat({ label, value, tone = 'ink' }: { label: ReactNode; value: ReactNode; tone?: Tone }) {
  return (
    <div className="flex items-baseline justify-between gap-4 border-b border-line py-3">
      <span className="text-muted">{label}</span>
      <span className={cn('num text-right', toneText[tone])}>{value}</span>
    </div>
  )
}

export function Pill({ children, tone = 'muted' }: { children: ReactNode; tone?: Tone }) {
  const bg: Record<Tone, string> = { ink: 'bg-raise text-ink', signal: 'bg-signal-soft text-signal', warn: 'bg-warn-soft text-warn', ok: 'bg-ok-soft text-ok', muted: 'bg-raise text-muted' }
  return <span className={cn('num inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium', bg[tone])}>{children}</span>
}

type BtnStyle = 'plain' | 'ink' | 'signal' | 'danger'
export function Btn({ variant = 'plain', className, busy, children, ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: BtnStyle; busy?: boolean }) {
  const styles: Record<BtnStyle, string> = {
    plain: 'bg-raise text-ink',
    ink: 'bg-ink text-bg',
    signal: 'bg-signal text-signal-ink',
    danger: 'bg-bad text-white',
  }
  return (
    <button
      type="button"
      {...rest}
      disabled={rest.disabled || busy}
      aria-busy={busy || undefined}
      className={cn('inline-flex min-h-[54px] w-full items-center justify-center gap-2 rounded-full px-6 text-[15px] font-semibold transition-opacity disabled:opacity-50', styles[variant], className)}
    >
      {busy ? t('Working...') : children}
    </button>
  )
}

/** A small text button for secondary actions inside rows. */
export function TextBtn({ className, ...rest }: ButtonHTMLAttributes<HTMLButtonElement>) {
  return <button type="button" {...rest} className={cn('min-h-12 rounded-full px-3 text-sm font-semibold text-signal disabled:opacity-50', className)} />
}

/** Needs you: one plain sentence and at most one fix. */
export function Notice({ children, action }: { children: ReactNode; action?: ReactNode }) {
  return (
    <div role="alert" className="my-3 rounded-3xl bg-signal-soft p-4 text-ink">
      <div className="flex gap-3">
        <WarningCircle size={22} className="shrink-0 text-signal" aria-hidden />
        <div className="min-w-0 flex-1 text-[15px]">{children}</div>
      </div>
      {action && <div className="mt-3">{action}</div>}
    </div>
  )
}

/** Neutral information. */
export function Banner({ children }: { children: ReactNode }) {
  return <div className="my-3 rounded-3xl bg-raise p-4 text-[15px] text-muted">{children}</div>
}

export function Empty({ title, sub }: { title: ReactNode; sub?: ReactNode }) {
  return (
    <div className="py-6">
      <p className="text-xl font-semibold">{title}</p>
      {sub && <p className="mt-1 text-sm text-muted">{sub}</p>}
    </div>
  )
}

export function Loading() {
  return (
    <div role="progressbar" aria-label={t('Loading')} className="my-3 h-0.5 w-full overflow-hidden rounded bg-line">
      <div className="live-dot h-full w-1/3 bg-faint" />
    </div>
  )
}

/** Could not load: the real cause, and a way to try again. */
export function ErrorLine({ error, onRetry }: { error: ApiError | Error | null; onRetry?: () => void }) {
  if (!error) return null
  const status = 'status' in error ? error.status : undefined
  const text = status === 0 ? t('The agent did not answer. Check the connection.') : error.message
  return (
    <div role="alert" className="my-3 flex items-center justify-between gap-3 border-b border-line py-3 text-[15px]">
      <span className="text-bad">{text}</span>
      {onRetry && <TextBtn onClick={onRetry}>{t('Try again')}</TextBtn>}
    </div>
  )
}

export function Meter({ value, label, detail }: { value: number; label: string; detail?: ReactNode }) {
  const v = Math.max(0, Math.min(1, Number.isFinite(value) ? value : 0))
  const tone: Tone = v >= 0.9 ? 'signal' : v >= 0.8 ? 'warn' : 'ink'
  return (
    <div className="py-2">
      <div className="flex items-baseline justify-between text-sm">
        <span className="text-muted">{label}</span>
        <span className={cn('num', toneText[tone])}>{detail}</span>
      </div>
      <div role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(v * 100)} className="mt-1.5 h-2 w-full overflow-hidden rounded-full bg-raise">
        <div className={cn('h-full rounded-full', toneBg[tone])} style={{ width: `${v * 100}%` }} />
      </div>
    </div>
  )
}

export function Toggle({ checked, onChange, label, sub, disabled }: { checked: boolean; onChange: (v: boolean) => void; label: ReactNode; sub?: ReactNode; disabled?: boolean }) {
  return (
    <label className="flex min-h-14 items-center gap-3 border-b border-line py-3">
      <span className="min-w-0 flex-1">
        <span className="block text-[15px] font-medium">{label}</span>
        {sub && <span className="block text-sm text-muted">{sub}</span>}
      </span>
      <Switch.Root
        checked={checked}
        onCheckedChange={onChange}
        disabled={disabled}
        className="relative h-7 w-12 shrink-0 rounded-full bg-line transition-colors disabled:opacity-50 data-[state=checked]:bg-signal"
      >
        <Switch.Thumb className="block size-6 translate-x-0.5 rounded-full bg-card shadow transition-transform data-[state=checked]:translate-x-[22px]" />
      </Switch.Root>
    </label>
  )
}

export function Seg<T extends string>({ value, options, onChange, label }: { value: T; options: { value: T; label: string }[]; onChange: (v: T) => void; label: string }) {
  return (
    <div role="radiogroup" aria-label={label} className="flex gap-1 rounded-full bg-raise p-1">
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          role="radio"
          aria-checked={o.value === value}
          onClick={() => onChange(o.value)}
          className={cn('min-h-10 flex-1 rounded-full px-3 text-sm font-medium', o.value === value ? 'bg-card text-ink shadow-sm' : 'text-muted')}
        >
          {o.label}
        </button>
      ))}
    </div>
  )
}

export interface TabDef {
  value: string
  label: string
  content: ReactNode
}

export function Tabs({ tabs, value, onChange, label }: { tabs: TabDef[]; value: string; onChange: (v: string) => void; label: string }) {
  return (
    <RTabs.Root value={value} onValueChange={onChange}>
      <RTabs.List aria-label={label} className="-mx-1 flex gap-1 overflow-x-auto pb-1">
        {tabs.map((tab) => (
          <RTabs.Trigger
            key={tab.value}
            value={tab.value}
            className="min-h-11 shrink-0 rounded-full px-4 text-sm font-medium text-muted data-[state=active]:bg-ink data-[state=active]:text-bg"
          >
            {tab.label}
          </RTabs.Trigger>
        ))}
      </RTabs.List>
      {tabs.map((tab) => (
        <RTabs.Content key={tab.value} value={tab.value} className="mt-2">
          {tab.content}
        </RTabs.Content>
      ))}
    </RTabs.Root>
  )
}

/** Bottom sheet (SheetFrame: 32 px top radius, grab handle). */
export function Sheet({ open, onOpenChange, title, children }: { open: boolean; onOpenChange: (v: boolean) => void; title: ReactNode; children: ReactNode }) {
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-40 bg-scrim" />
        <Dialog.Content
          aria-describedby={undefined}
          className="sheet-in fixed inset-x-0 bottom-0 z-40 mx-auto max-h-[88dvh] w-full max-w-2xl overflow-y-auto rounded-t-[32px] bg-card px-[22px] pt-3 pb-[max(env(safe-area-inset-bottom),22px)]"
        >
          <div className="mx-auto mb-3 h-1 w-10 rounded-full bg-line" aria-hidden />
          <Dialog.Title className="text-2xl font-bold tracking-tight">{title}</Dialog.Title>
          <div className="mt-3">{children}</div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}

/** Confirmation for risky actions: says what happens, one confirm button (danger for destructive). */
export function Confirm({
  trigger,
  title,
  body,
  confirm,
  onConfirm,
  danger = true,
}: {
  trigger: (open: () => void) => ReactNode
  title: string
  body: ReactNode
  confirm: string
  onConfirm: () => void
  danger?: boolean
}) {
  const [open, setOpen] = useState(false)
  return (
    <AlertDialog.Root open={open} onOpenChange={setOpen}>
      {trigger(() => setOpen(true))}
      <AlertDialog.Portal>
        <AlertDialog.Overlay className="fixed inset-0 z-50 bg-scrim" />
        <AlertDialog.Content className="sheet-in fixed inset-x-0 bottom-0 z-50 mx-auto w-full max-w-2xl rounded-t-[32px] bg-card px-[22px] pt-5 pb-[max(env(safe-area-inset-bottom),22px)]">
          <AlertDialog.Title className="text-2xl font-bold tracking-tight">{title}</AlertDialog.Title>
          <AlertDialog.Description asChild>
            <div className="mt-2 text-[15px] text-muted">{body}</div>
          </AlertDialog.Description>
          <div className="mt-5 flex flex-col gap-2">
            <AlertDialog.Action asChild>
              <Btn variant={danger ? 'danger' : 'signal'} onClick={onConfirm}>
                {confirm}
              </Btn>
            </AlertDialog.Action>
            <AlertDialog.Cancel asChild>
              <Btn>{t('Cancel')}</Btn>
            </AlertDialog.Cancel>
          </div>
        </AlertDialog.Content>
      </AlertDialog.Portal>
    </AlertDialog.Root>
  )
}

export function Field({ label, ...rest }: React.InputHTMLAttributes<HTMLInputElement> & { label: string }) {
  return (
    <label className="block py-2">
      <span className="mb-1 block text-sm text-muted">{label}</span>
      <input
        {...rest}
        className={cn('min-h-12 w-full rounded-2xl border border-line bg-card px-4 text-[15px] text-ink outline-none focus:border-signal', rest.className)}
      />
    </label>
  )
}

/** 60 day bars of uptime (DayBars). */
export function DayBars({ days, label }: { days: { date: string; upPercent: number; downMinutes: number }[]; label: string }) {
  return (
    <div role="img" aria-label={label} className="flex h-8 items-end gap-[2px]">
      {days.map((d) => (
        <span
          key={d.date}
          title={`${d.date} ${d.upPercent}%`}
          className={cn('flex-1 rounded-sm', d.upPercent >= 99.9 ? 'bg-ok' : d.upPercent >= 99 ? 'bg-warn' : 'bg-signal')}
          style={{ height: `${Math.max(20, Math.min(100, d.upPercent))}%` }}
        />
      ))}
    </div>
  )
}

/** Sparkline (Spark), an SVG path over the points; `label` states the conclusion for screen readers. */
export function Spark({ points, label, max }: { points: number[]; label: string; max?: number }) {
  if (points.length < 2) return null
  const top = max ?? Math.max(...points, 1)
  const d = points.map((p, i) => `${i ? 'L' : 'M'}${((i / (points.length - 1)) * 100).toFixed(2)},${(28 - (Math.max(0, p) / top) * 26).toFixed(2)}`).join(' ')
  return (
    <svg role="img" aria-label={label} viewBox="0 0 100 28" preserveAspectRatio="none" className="h-7 w-full">
      <path d={d} fill="none" stroke="currentColor" strokeWidth={1.5} vectorEffect="non-scaling-stroke" />
    </svg>
  )
}

/** Monospace log lines (LogBox). */
export function LogBox({ lines, empty }: { lines: { t?: string; line: string }[]; empty: string }) {
  if (!lines.length) return <p className="py-4 text-sm text-muted">{empty}</p>
  return (
    <pre role="log" aria-live="off" className="num max-h-[60dvh] overflow-auto rounded-2xl bg-raise p-3 text-xs leading-5 whitespace-pre-wrap break-all">
      {lines.map((l, i) => (
        <div key={i}>
          {l.t && <span className="text-faint">{l.t.slice(11, 19)} </span>}
          {l.line}
        </div>
      ))}
    </pre>
  )
}
