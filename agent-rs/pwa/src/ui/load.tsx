// The standard states of design/screens.md 0.4 around one query: first load, could not load (cause + retry, last
// data kept below), owner-only refusal, empty, normal.
import type { UseQueryResult } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import type { ApiError } from '@/api/client'
import { t } from '@/lib/i18n'
import { ownerOnly } from '@/state/query'
import { Banner, Empty, ErrorLine, Loading } from './kit'

export function Load<T>({
  q,
  children,
  isEmpty,
  empty,
}: {
  q: UseQueryResult<T, ApiError>
  children: (data: T) => ReactNode
  isEmpty?: (data: T) => boolean
  empty?: { title: string; sub?: string }
}) {
  if (q.error && ownerOnly(q.error)) return <Banner>{t('Only the owner phone can see this.')}</Banner>
  const data = q.data
  return (
    <>
      {q.isPending && data === undefined && <Loading />}
      {q.error && <ErrorLine error={q.error} onRetry={() => void q.refetch()} />}
      {data !== undefined && (isEmpty?.(data) && empty ? <Empty title={empty.title} sub={empty.sub} /> : children(data))}
    </>
  )
}
