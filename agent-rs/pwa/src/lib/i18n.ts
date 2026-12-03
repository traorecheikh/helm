// English text is the key; French comes from FR (src/lib/fr.ts). tests/i18n.test.ts scans the sources and fails when
// a t() literal has no French entry, so the two languages cannot drift apart. The agent translates its own
// error messages when Accept-Language is French (see api/client.ts).
import { useSyncExternalStore } from 'react'
import { FR } from './fr'

export type Lang = 'en' | 'fr'
const KEY = 'helm.lang'

function initial(): Lang {
  try {
    const saved = localStorage.getItem(KEY)
    if (saved === 'en' || saved === 'fr') return saved
  } catch {
    /* private mode: fall back to the browser language */
  }
  return typeof navigator !== 'undefined' && navigator.language.toLowerCase().startsWith('fr') ? 'fr' : 'en'
}

let lang: Lang = initial()
const listeners = new Set<() => void>()

export const getLang = (): Lang => lang

export function setLang(next: Lang): void {
  lang = next
  try {
    localStorage.setItem(KEY, next)
  } catch {
    /* not persisted */
  }
  if (typeof document !== 'undefined') document.documentElement.lang = next
  for (const l of listeners) l()
}

export function useLang(): Lang {
  return useSyncExternalStore(
    (cb) => {
      listeners.add(cb)
      return () => listeners.delete(cb)
    },
    getLang,
    getLang,
  )
}

/** Translate, then fill `{name}` placeholders. */
export function t(en: string, vars?: Record<string, string | number>): string {
  const text = lang === 'fr' ? (FR[en] ?? en) : en
  if (!vars) return text
  return text.replace(/\{(\w+)\}/g, (m, k: string) => (k in vars ? String(vars[k]) : m))
}

/** Pick the agent's bilingual field (`title`/`titleFr`, `reason`/`reasonFr`...). */
export function pick(en: string | null | undefined, fr: string | null | undefined): string {
  return (lang === 'fr' ? fr || en : en || fr) ?? ''
}
