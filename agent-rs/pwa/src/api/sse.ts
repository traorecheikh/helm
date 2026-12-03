// Server-Sent Events over a signed fetch. EventSource cannot send the X-Helm-* headers, so the stream is read with
// fetch and parsed with eventsource-parser. `follow` reconnects with backoff (each attempt is signed afresh, a nonce
// is single use) and pauses while the page is hidden.
import { createParser, type EventSourceMessage } from 'eventsource-parser'
import { ApiError, rawFetch } from './client'

export interface SseEvent {
  type: string
  data: string
}

/** Reads a text/event-stream body to the end, calling `onEvent` for every event (comments such as keepalives are
 * skipped by the parser). Resolves when the server closes the stream. */
export async function readEvents(body: ReadableStream<Uint8Array>, onEvent: (e: SseEvent) => void, signal?: AbortSignal): Promise<void> {
  const parser = createParser({
    onEvent: (m: EventSourceMessage) => onEvent({ type: m.event ?? 'message', data: m.data }),
  })
  const reader = body.getReader()
  const decoder = new TextDecoder()
  const cancel = () => void reader.cancel().catch(() => {})
  signal?.addEventListener('abort', cancel, { once: true })
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      parser.feed(decoder.decode(value, { stream: true }))
    }
  } finally {
    signal?.removeEventListener('abort', cancel)
  }
}

/** Parses a JSON `data:` line, or null. */
export function parseData<T>(e: SseEvent): T | null {
  try {
    return JSON.parse(e.data) as T
  } catch {
    return null
  }
}

/** Opens one stream: resolves when it ends, throws ApiError on an HTTP error (401, 403, 503 Too many live
 * connections...) or a network failure. */
export async function openStream(target: string, onEvent: (e: SseEvent) => void, signal: AbortSignal, onOpen?: () => void): Promise<void> {
  const response = await rawFetch('GET', target, undefined, { signal, headers: { Accept: 'text/event-stream' }, cache: 'no-store' })
  if (!response.ok || !response.body) {
    const body = (await response.json().catch(() => null)) as { error?: string } | null
    throw new ApiError(response.status, body?.error ?? `HTTP ${response.status}`)
  }
  onOpen?.()
  await readEvents(response.body, onEvent, signal)
}

export type StreamState = 'connecting' | 'open' | 'paused' | 'retrying' | 'closed'

export interface FollowOptions {
  onEvent: (e: SseEvent) => void
  onState?: (s: StreamState, error?: ApiError) => void
  /** Reconnect after the server ends the stream (true for /events, false for a finished log). */
  reconnect?: boolean
  /** Base and ceiling of the exponential backoff, in ms. */
  minDelay?: number
  maxDelay?: number
  /** Pause while the document is hidden (default true). */
  pauseWhenHidden?: boolean
  /** Errors that end the loop instead of retrying (default: 401, 403, 400, 404). */
  fatal?: (e: ApiError) => boolean
}

export const backoff = (attempt: number, min: number, max: number, random = Math.random): number =>
  Math.min(max, min * 2 ** attempt) * (0.75 + random() * 0.5)

/** Follows a stream until `stop()` is called. */
export function follow(target: string, opts: FollowOptions): () => void {
  const min = opts.minDelay ?? 1000
  const max = opts.maxDelay ?? 30000
  const pauseWhenHidden = opts.pauseWhenHidden ?? true
  const fatal = opts.fatal ?? ((e: ApiError) => [400, 401, 403, 404].includes(e.status))
  let stopped = false
  let attempt = 0
  let controller: AbortController | null = null
  let timer: ReturnType<typeof setTimeout> | null = null
  const hidden = () => pauseWhenHidden && typeof document !== 'undefined' && document.visibilityState === 'hidden'

  const schedule = (delay: number) => {
    if (stopped) return
    timer = setTimeout(run, delay)
  }

  async function run(): Promise<void> {
    timer = null
    if (stopped) return
    if (hidden()) {
      opts.onState?.('paused')
      return
    }
    controller = new AbortController()
    opts.onState?.('connecting')
    try {
      await openStream(
        target,
        (e) => {
          attempt = 0
          opts.onEvent(e)
        },
        controller.signal,
        () => {
          attempt = 0
          opts.onState?.('open')
        },
      )
      if (stopped || controller.signal.aborted) return
      if (!opts.reconnect) {
        opts.onState?.('closed')
        stopped = true
        return
      }
      opts.onState?.('retrying')
      schedule(backoff(attempt++, min, max))
    } catch (e) {
      if (stopped || controller.signal.aborted) return
      const err = e instanceof ApiError ? e : new ApiError(0, String(e))
      if (fatal(err)) {
        stopped = true
        opts.onState?.('closed', err)
        return
      }
      opts.onState?.('retrying', err)
      schedule(backoff(attempt++, min, max))
    }
  }

  const onVisibility = () => {
    if (stopped) return
    if (hidden()) {
      controller?.abort()
      if (timer) clearTimeout(timer)
      timer = null
      opts.onState?.('paused')
    } else if (!timer && (!controller || controller.signal.aborted)) {
      attempt = 0
      void run()
    }
  }
  if (typeof document !== 'undefined') document.addEventListener('visibilitychange', onVisibility)
  void run()

  return () => {
    stopped = true
    controller?.abort()
    if (timer) clearTimeout(timer)
    if (typeof document !== 'undefined') document.removeEventListener('visibilitychange', onVisibility)
  }
}
