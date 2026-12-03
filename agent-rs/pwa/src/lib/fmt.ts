// Formatting shared by every screen (Android components/Fmt.kt): clock, day, ago, duration, size, pct, flag.
// French: "Mo / Go", a narrow no-break space before % and between a number and its unit, 24 h clock.
import { getLang, t } from './i18n'

const NNBSP = ' '
const locale = () => (getLang() === 'fr' ? 'fr-FR' : 'en-GB')

/** Unix seconds (or an ISO string) to a Date, null when invalid. */
export function toDate(v: number | string | null | undefined): Date | null {
  if (v === null || v === undefined || v === '') return null
  const d = typeof v === 'number' ? new Date(v * 1000) : new Date(v)
  return Number.isNaN(d.getTime()) ? null : d
}

export function clock(v: number | string | null | undefined): string {
  const d = toDate(v)
  return d ? d.toLocaleTimeString(locale(), { hour: '2-digit', minute: '2-digit', hour12: false }) : '-'
}

export function day(v: number | string | null | undefined): string {
  const d = toDate(v)
  return d ? d.toLocaleDateString(locale(), { day: 'numeric', month: 'short' }) : '-'
}

export function dateTime(v: number | string | null | undefined): string {
  const d = toDate(v)
  return d ? `${day(v)} ${clock(v)}` : '-'
}

/** Seconds to "45 s", "6 min", "3 h 10", "2 d". */
export function duration(sec: number): string {
  const s = Math.max(0, Math.round(sec))
  if (s < 60) return `${s}${NNBSP}s`
  if (s < 3600) return `${Math.round(s / 60)}${NNBSP}min`
  if (s < 86400) {
    const h = Math.floor(s / 3600)
    const m = Math.round((s % 3600) / 60)
    return m ? `${h}${NNBSP}h${NNBSP}${String(m).padStart(2, '0')}` : `${h}${NNBSP}h`
  }
  return `${Math.round(s / 86400)}${NNBSP}${t('d')}`
}

/** "3 min ago" from unix seconds (or ISO); `now` in ms for tests. */
export function ago(v: number | string | null | undefined, now = Date.now()): string {
  const d = toDate(v)
  if (!d) return '-'
  const s = (now - d.getTime()) / 1000
  if (s < 45) return t('just now')
  return t('{d} ago', { d: duration(s) })
}

export function size(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return '-'
  const fr = getLang() === 'fr'
  const units = fr ? ['o', 'Ko', 'Mo', 'Go', 'To'] : ['B', 'KB', 'MB', 'GB', 'TB']
  let v = Math.abs(bytes)
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  const n = i === 0 || v >= 10 ? Math.round(v).toString() : v.toFixed(1)
  return `${bytes < 0 ? '-' : ''}${fr ? n.replace('.', ',') : n}${NNBSP}${units[i]}`
}

export function pct(v: number | null | undefined, digits = 0): string {
  if (v === null || v === undefined || !Number.isFinite(v)) return '-'
  const n = v.toFixed(digits)
  return getLang() === 'fr' ? `${n.replace('.', ',')}${NNBSP}%` : `${n}%`
}

export function count(n: number): string {
  return n.toLocaleString(locale())
}

/** ISO country code to its flag emoji; "" for anything else. */
export function flag(code: string | null | undefined): string {
  if (!code || !/^[A-Za-z]{2}$/.test(code)) return ''
  return String.fromCodePoint(...[...code.toUpperCase()].map((c) => 0x1f1a5 + c.charCodeAt(0)))
}

/** Unix seconds from a Date (or ms). */
export const unix = (d: Date | number = Date.now()): number => Math.floor((typeof d === 'number' ? d : d.getTime()) / 1000)
