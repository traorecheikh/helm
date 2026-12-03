// TanStack Query defaults (Android rememberLoad: fresh for 10 s, one retry) and two thin hooks used by every screen.
import { QueryClient, useMutation, useQuery, useQueryClient, type QueryKey } from '@tanstack/react-query'
import { ApiError, toApiError } from '@/api/client'
import { t } from '@/lib/i18n'
import { useSession } from './session'
import { useToast } from './toast'

/** The agent's owner-only refusal, in English or French (core i18n FR_ERRORS). */
const OWNER_ONLY = new Set(['Only the owner phone can do this', 'Seul le téléphone propriétaire peut faire ça'])
export const ownerOnly = (e: unknown): boolean => e instanceof ApiError && e.status === 403 && OWNER_ONLY.has(e.message)

export function makeQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: 10_000,
        gcTime: 10 * 60_000,
        // One retry, never for an answer the agent meant (4xx), never when offline.
        retry: (n, e) => n < 1 && !(e instanceof ApiError && (e.status >= 400 || e.status === 0)),
        refetchOnWindowFocus: true,
        refetchIntervalInBackground: false,
      },
      mutations: { retry: false },
    },
  })
}

export interface ApiOptions {
  /** Poll while the page is visible (EveryWhileVisible). */
  every?: number
  enabled?: boolean
}

export function useApi<T>(key: QueryKey, fn: () => Promise<T>, opts: ApiOptions = {}) {
  return useQuery<T, ApiError>({
    queryKey: key,
    queryFn: async () => {
      try {
        return await fn()
      } catch (e) {
        throw toApiError(e)
      }
    },
    refetchInterval: opts.every,
    enabled: opts.enabled ?? true,
  })
}

export interface ActionOptions<V, R> {
  /** Query keys (prefixes) refreshed after success. */
  invalidate?: QueryKey[]
  /** Toast after success. */
  done?: (result: R, vars: V) => string | null
  onDone?: (result: R, vars: V) => void
}

/** A write: errors are toasted with the agent's own message (already French when asked); a 403 on an owner action
 * tells us this phone is a member. */
export function useAction<V, R>(fn: (vars: V) => Promise<R>, opts: ActionOptions<V, R> = {}) {
  const client = useQueryClient()
  const toast = useToast()
  const { demote } = useSession()
  return useMutation<R, ApiError, V>({
    mutationFn: async (vars) => {
      try {
        return await fn(vars)
      } catch (e) {
        throw toApiError(e)
      }
    },
    onSuccess: (result, vars) => {
      for (const key of opts.invalidate ?? []) void client.invalidateQueries({ queryKey: key })
      const text = opts.done?.(result, vars)
      if (text) toast(text, 'ok')
      opts.onDone?.(result, vars)
    },
    onError: (e) => {
      if (ownerOnly(e)) demote()
      toast(e.offline ? t('The agent did not answer. Nothing changed.') : e.message, 'bad')
    },
  })
}
