// A followed log stream (container logs, deploy logs): signed SSE frames `event: line` {t, line}, then `event: end`.
// One mount follows one target: LiveLog remounts the stream when the target changes (key), so no state is reset in
// an effect.
import { useEffect, useRef, useState } from 'react'
import type { ApiError } from '@/api/client'
import { follow, parseData, type StreamState } from '@/api/sse'
import { t } from '@/lib/i18n'
import { Dot, ErrorLine, LogBox } from './kit'

const MAX_LINES = 1000

export interface LogLine {
  t?: string
  line: string
}

export function useLogStream(target: string, onEnd?: () => void) {
  const [lines, setLines] = useState<LogLine[]>([])
  const [state, setState] = useState<StreamState>('connecting')
  const [error, setError] = useState<ApiError | null>(null)
  const [ended, setEnded] = useState(false)
  const endRef = useRef(onEnd)
  useEffect(() => {
    endRef.current = onEnd
  }, [onEnd])
  useEffect(
    () =>
      follow(target, {
        reconnect: false,
        onState: (s, e) => {
          setState(s)
          setError(e ?? null)
        },
        onEvent: (e) => {
          if (e.type === 'end') {
            setEnded(true)
            endRef.current?.()
            return
          }
          const data = parseData<LogLine>(e)
          if (data && typeof data.line === 'string') setLines((l) => (l.length >= MAX_LINES ? [...l.slice(-MAX_LINES + 1), data] : [...l, data]))
        },
      }),
    [target],
  )
  return { lines, state, error, ended }
}

function Stream({ target, empty, onEnd }: { target: string; empty: string; onEnd?: () => void }) {
  const { lines, state, error, ended } = useLogStream(target, onEnd)
  const live = state === 'open' && !ended
  return (
    <div>
      <p className="flex items-center gap-2 py-2 text-sm text-muted">
        <Dot tone={live ? 'ok' : 'muted'} pulse={live} />
        {live ? t('Live') : ended || state === 'closed' ? t('Stream ended') : t('Connecting')}
      </p>
      <ErrorLine error={error} />
      <LogBox lines={lines} empty={empty} />
    </div>
  )
}

export function LiveLog({ target, empty, onEnd }: { target: string; empty: string; onEnd?: () => void }) {
  return <Stream key={target} target={target} empty={empty} onEnd={onEnd} />
}
