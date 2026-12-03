// The live bus: one signed /events stream while the app is visible. Each event refreshes the data it changes and is
// kept in a short list for Home. Frames are `event: <type>` + `data: <JSON without "type">` (CONTRACT.md 7.2).
import { useQueryClient, type QueryKey } from '@tanstack/react-query'
import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import type { Schemas } from '@/api/client'
import { follow, parseData, type SseEvent, type StreamState } from '@/api/sse'
import { useSession } from './session'

export type LiveEvent = Schemas['EventDoc'] & Record<string, unknown>

interface LiveValue {
  state: StreamState
  events: LiveEvent[]
}

const Ctx = createContext<LiveValue>({ state: 'closed', events: [] })

/** Which cached queries an event makes stale. */
export function staleKeys(e: LiveEvent): QueryKey[] {
  const keys: QueryKey[] = [['events-history']]
  if (e.type === 'ban' || ['threat_digest', 'geo_changed', 'panic_on', 'panic_off'].includes(e.kind ?? '')) keys.push(['shield'], ['security'], ['live'], ['panic'], ['geo'])
  if (e.type === 'dokploy') keys.push(['projects'], ['deployments'])
  if (['pair_request', 'device_revoked'].includes(e.kind ?? '')) keys.push(['devices'])
  if (['service_down', 'service_up', 'container_died', 'oom', 'unhealthy'].includes(e.kind ?? '')) keys.push(['uptime'], ['incidents'], ['containers'])
  if ((e.kind ?? '').startsWith('updates_') || (e.kind ?? '').startsWith('reboot_')) keys.push(['updates'])
  if ((e.kind ?? '').startsWith('vuln') || (e.kind ?? '').startsWith('autofix')) keys.push(['vulns'])
  if (e.kind === 'cleanup_done') keys.push(['disk'])
  return keys
}

export function toLiveEvent(e: SseEvent): LiveEvent | null {
  const data = parseData<Record<string, unknown>>(e)
  if (!data || typeof data !== 'object') return null
  return { id: '', at: Math.floor(Date.now() / 1000), ...data, type: e.type } as LiveEvent
}

export function LiveProvider({ children }: { children: ReactNode }) {
  const { phase } = useSession()
  const client = useQueryClient()
  const [state, setState] = useState<StreamState>('closed')
  const [events, setEvents] = useState<LiveEvent[]>([])

  useEffect(() => {
    if (phase !== 'paired') return
    const stop = follow('/events', {
      reconnect: true,
      onState: (s) => setState(s),
      onEvent: (raw) => {
        const e = toLiveEvent(raw)
        if (!e) return
        setState('open')
        setEvents((list) => [e, ...list.filter((x) => !e.id || x.id !== e.id)].slice(0, 50))
        for (const key of staleKeys(e)) void client.invalidateQueries({ queryKey: key })
      },
    })
    return stop
  }, [phase, client])

  const value = useMemo(() => ({ state, events }), [state, events])
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>
}

export const useLive = () => useContext(Ctx)
