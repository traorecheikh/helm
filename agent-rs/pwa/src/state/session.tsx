// Who this phone is to the agent: unpaired, or paired as owner / member, plus the app platform it shows.
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { auth } from '@/api/client'
import { deviceKey, forget, loadSession, saveSession, type Role, type Session } from '@/api/identity'
import { agent } from '@/api/endpoints'
import type { PlatformId } from '@/api/platform'

const PLATFORM_KEY = 'helm.platform'

export type Phase = 'loading' | 'unpaired' | 'paired'

interface SessionValue {
  phase: Phase
  session: Session | null
  role: Role | null
  isOwner: boolean
  platform: PlatformId | null
  setPlatform: (p: PlatformId) => void
  /** Called by the pairing flow once the agent knows this phone. */
  paired: (s: Session) => Promise<void>
  /** Sign out of this server: the key, the session and the cached data are dropped. */
  unpair: (reason?: string) => Promise<void>
  /** Why we went back to pairing (revoked...), shown once on the setup screen. */
  reason: string | null
  /** The agent refused an owner action (403): this phone is a member after all. */
  demote: () => void
}

const Ctx = createContext<SessionValue | null>(null)

function readPlatform(): PlatformId | null {
  try {
    const p = localStorage.getItem(PLATFORM_KEY)
    return p === 'dokploy' || p === 'coolify' || p === 'none' ? p : null
  } catch {
    return null
  }
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const client = useQueryClient()
  const [phase, setPhase] = useState<Phase>('loading')
  const [session, setSession] = useState<Session | null>(null)
  const [platform, setPlatformState] = useState<PlatformId | null>(readPlatform)
  const [reason, setReason] = useState<string | null>(null)

  const unpair = useCallback(
    async (why?: string) => {
      auth.signer = null
      await forget()
      client.clear()
      setSession(null)
      setReason(why ?? null)
      setPhase('unpaired')
    },
    [client],
  )

  const paired = useCallback(async (s: Session) => {
    const key = await deviceKey()
    await saveSession(s)
    auth.signer = { deviceId: s.deviceId, privateKey: key.privateKey }
    setReason(null)
    setSession(s)
    setPhase('paired')
  }, [])

  useEffect(() => {
    let live = true
    void (async () => {
      const s = await loadSession().catch(() => undefined)
      if (!live) return
      if (!s) {
        setPhase('unpaired')
        return
      }
      const key = await deviceKey()
      if (!live) return
      auth.signer = { deviceId: s.deviceId, privateKey: key.privateKey }
      setSession(s)
      setPhase('paired')
    })()
    return () => {
      live = false
    }
  }, [])

  useEffect(() => {
    auth.onUnpaired = () => void unpair('revoked')
    return () => {
      auth.onUnpaired = () => {}
    }
  }, [unpair])

  const setPlatform = useCallback((p: PlatformId) => {
    try {
      localStorage.setItem(PLATFORM_KEY, p)
    } catch {
      /* kept in memory */
    }
    setPlatformState(p)
  }, [])

  const demote = useCallback(() => {
    setSession((s) => {
      if (!s || s.role === 'member') return s
      const next = { ...s, role: 'member' as const }
      void saveSession(next)
      return next
    })
  }, [])

  // The owner can give or take owner rights at any time: ask the agent what this phone is now.
  useQuery({
    queryKey: ['role'],
    enabled: phase === 'paired',
    refetchInterval: 30_000,
    queryFn: async () => {
      const caps = await agent.capabilities()
      const role: Role | null = caps.role === 'owner' || caps.role === 'member' ? caps.role : null
      setSession((s) => {
        if (!s || !role || s.role === role) return s
        const next = { ...s, role }
        void saveSession(next)
        return next
      })
      return role
    },
  })

  const value = useMemo<SessionValue>(
    () => ({
      phase,
      session,
      role: session?.role ?? null,
      isOwner: session?.role === 'owner',
      platform,
      setPlatform,
      paired,
      unpair,
      reason,
      demote,
    }),
    [phase, session, platform, setPlatform, paired, unpair, reason, demote],
  )
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>
}

export function useSession(): SessionValue {
  const v = useContext(Ctx)
  if (!v) throw new Error('useSession outside SessionProvider')
  return v
}
