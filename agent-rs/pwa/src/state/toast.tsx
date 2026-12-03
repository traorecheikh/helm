// Short results of actions ("Banned 203.0.113.7", "The redeploy did not start: ..."), read out by screen readers.
import { createContext, useCallback, useContext, useMemo, useRef, useState, type ReactNode } from 'react'
import { cn } from '@/lib/utils'

export type Tone = 'ok' | 'bad' | 'plain'
interface Item {
  id: number
  text: string
  tone: Tone
}

const Ctx = createContext<(text: string, tone?: Tone) => void>(() => {})

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<Item[]>([])
  const next = useRef(0)
  const push = useCallback((text: string, tone: Tone = 'plain') => {
    const id = ++next.current
    setItems((list) => [...list.slice(-2), { id, text, tone }])
    setTimeout(() => setItems((list) => list.filter((i) => i.id !== id)), tone === 'bad' ? 7000 : 4000)
  }, [])
  const value = useMemo(() => push, [push])
  return (
    <Ctx.Provider value={value}>
      {children}
      <div aria-live="polite" role="status" className="pointer-events-none fixed inset-x-0 bottom-28 z-50 flex flex-col items-center gap-2 px-4">
        {items.map((i) => (
          <div
            key={i.id}
            className={cn(
              'sheet-in pointer-events-auto max-w-md rounded-2xl px-4 py-3 text-sm shadow-lg',
              i.tone === 'bad' ? 'bg-bad-soft text-bad' : i.tone === 'ok' ? 'bg-ok-soft text-ok' : 'bg-ink text-bg',
            )}
          >
            {i.text}
          </div>
        ))}
      </div>
    </Ctx.Provider>
  )
}

export const useToast = () => useContext(Ctx)
