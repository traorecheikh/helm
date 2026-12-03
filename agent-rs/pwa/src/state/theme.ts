// Theme: follow the system, or force light / dark (data-theme on <html>, see index.css).
import { useEffect, useSyncExternalStore } from 'react'

export type Theme = 'system' | 'light' | 'dark'
const KEY = 'helm.theme'
const listeners = new Set<() => void>()

function read(): Theme {
  try {
    const v = localStorage.getItem(KEY)
    return v === 'light' || v === 'dark' ? v : 'system'
  } catch {
    return 'system'
  }
}

let current: Theme = read()

export function setTheme(next: Theme): void {
  current = next
  try {
    localStorage.setItem(KEY, next)
  } catch {
    /* kept for this visit */
  }
  for (const l of listeners) l()
}

export function useTheme(): Theme {
  const theme = useSyncExternalStore(
    (cb) => {
      listeners.add(cb)
      return () => listeners.delete(cb)
    },
    () => current,
    () => current,
  )
  useEffect(() => {
    if (theme === 'system') document.documentElement.removeAttribute('data-theme')
    else document.documentElement.setAttribute('data-theme', theme)
  }, [theme])
  return theme
}
