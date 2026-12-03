import { http, HttpResponse } from 'msw'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { auth } from '@/api/client'
import { deviceKey } from '@/api/identity'
import { backoff, follow, parseData, readEvents, type SseEvent, type StreamState } from '@/api/sse'
import { agent } from '@/mocks/agent'
import { staleKeys, toLiveEvent } from '@/state/live'
import { pairAs } from './pair'
import { server } from './server'

const enc = new TextEncoder()

function chunks(parts: string[]): ReadableStream<Uint8Array> {
  return new ReadableStream({
    start(c) {
      for (const p of parts) c.enqueue(enc.encode(p))
      c.close()
    },
  })
}

async function collect(parts: string[]): Promise<SseEvent[]> {
  const out: SseEvent[] = []
  await readEvents(chunks(parts), (e) => out.push(e))
  return out
}

describe('readEvents (the SSE parser)', () => {
  it('parses the agent frames: event type and JSON data', async () => {
    const events = await collect(['event: ban\ndata: {"ip": "203.0.113.7"}\n\n', 'event: system\ndata: {"kind": "service_down"}\n\n'])
    expect(events).toEqual([
      { type: 'ban', data: '{"ip": "203.0.113.7"}' },
      { type: 'system', data: '{"kind": "service_down"}' },
    ])
  })

  it('skips keepalive comments', async () => {
    expect(await collect([': keepalive\n\n', 'event: line\ndata: {}\n\n', ': keepalive\n\n'])).toEqual([{ type: 'line', data: '{}' }])
  })

  it('joins a frame split across chunks, even inside a UTF-8 character', async () => {
    const frame = enc.encode('event: line\ndata: {"line": "café ✓"}\n\n')
    const cut = 30 // inside "é" or "✓"
    const stream = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(frame.slice(0, cut))
        c.enqueue(frame.slice(cut))
        c.close()
      },
    })
    const out: SseEvent[] = []
    await readEvents(stream, (e) => out.push(e))
    expect(parseData<{ line: string }>(out[0] as SseEvent)?.line).toBe('café ✓')
  })

  it('defaults the type to message and handles CRLF and multi-line data', async () => {
    expect(await collect(['data: a\r\ndata: b\r\n\r\n'])).toEqual([{ type: 'message', data: 'a\nb' }])
  })

  it('ignores an unfinished last frame', async () => {
    expect(await collect(['event: line\ndata: {"a": 1}'])).toEqual([])
  })

  it('parseData returns null for non-JSON', () => {
    expect(parseData({ type: 'x', data: 'nope' })).toBeNull()
    expect(parseData<{ a: number }>({ type: 'x', data: '{"a": 1}' })).toEqual({ a: 1 })
  })

  it('stops reading when aborted', async () => {
    const controller = new AbortController()
    const stream = new ReadableStream<Uint8Array>({ start: (c) => c.enqueue(enc.encode('event: a\ndata: 1\n\n')) })
    const out: SseEvent[] = []
    const done = readEvents(stream, (e) => out.push(e), controller.signal)
    await vi.waitFor(() => expect(out).toHaveLength(1))
    controller.abort()
    await done
  })
})

describe('backoff', () => {
  it('grows exponentially with jitter, capped', () => {
    expect(backoff(0, 1000, 30000, () => 0.5)).toBe(1000)
    expect(backoff(3, 1000, 30000, () => 0.5)).toBe(8000)
    expect(backoff(10, 1000, 30000, () => 0.5)).toBe(30000)
    expect(backoff(0, 1000, 30000, () => 0)).toBe(750)
    expect(backoff(0, 1000, 30000, () => 1)).toBe(1250)
  })
})

describe('follow', () => {
  let stop: (() => void) | null = null
  afterEach(() => {
    stop?.()
    stop = null
    Object.defineProperty(document, 'visibilityState', { value: 'visible', configurable: true })
  })

  async function signIn() {
    const id = await pairAs('owner')
    auth.signer = { deviceId: id, privateKey: (await deviceKey()).privateKey }
  }

  it('opens a signed /events stream and delivers events', async () => {
    await signIn()
    const events: SseEvent[] = []
    const states: StreamState[] = []
    stop = follow('/events', { reconnect: true, onEvent: (e) => events.push(e), onState: (s) => states.push(s) })
    await vi.waitFor(() => expect(states).toContain('open'))
    agent.emit('ban', { ip: '192.0.2.5' })
    await vi.waitFor(() => expect(events.map((e) => e.type)).toContain('ban'))
    expect(parseData<{ ip: string }>(events.find((e) => e.type === 'ban') as SseEvent)?.ip).toBe('192.0.2.5')
  })

  it('reconnects with a new signature after the server ends the stream', async () => {
    await signIn()
    const states: StreamState[] = []
    stop = follow('/events', { reconnect: true, minDelay: 5, maxDelay: 10, onEvent: () => {}, onState: (s) => states.push(s) })
    await vi.waitFor(() => expect(states).toContain('open'))
    agent.endStreams()
    await vi.waitFor(() => expect(states.filter((s) => s === 'open').length).toBeGreaterThanOrEqual(2))
    expect(states).toContain('retrying')
    // Two connections, two different nonces accepted by the agent.
    expect(agent.calls.filter((c) => c === 'GET /events').length).toBeGreaterThanOrEqual(2)
  })

  it('retries a 503 (too many live connections) and a network error', async () => {
    await signIn()
    let n = 0
    server.use(
      http.get('*/events', () => {
        n++
        if (n === 1) return HttpResponse.json({ error: 'Too many live connections' }, { status: 503 })
        if (n === 2) return HttpResponse.error()
        return new HttpResponse(chunks(['event: system\ndata: {"kind": "x"}\n\n']), { headers: { 'Content-Type': 'text/event-stream' } })
      }),
    )
    const errors: string[] = []
    const events: SseEvent[] = []
    stop = follow('/events', { reconnect: true, minDelay: 1, maxDelay: 5, onEvent: (e) => events.push(e), onState: (_, e) => e && errors.push(e.message) })
    await vi.waitFor(() => expect(events.length).toBeGreaterThan(0))
    stop?.()
    expect(errors[0]).toBe('Too many live connections')
    expect(errors.slice(0, 2)).toEqual(['Too many live connections', expect.any(String)])
  })

  it('gives up on 401 (revoked) and 403', async () => {
    await signIn()
    server.use(http.get('*/events', () => HttpResponse.json({ error: 'revoked' }, { status: 401 })))
    const onUnpaired = vi.fn<() => void>()
    auth.onUnpaired = onUnpaired
    const states: [StreamState, string | undefined][] = []
    stop = follow('/events', { reconnect: true, minDelay: 1, onEvent: () => {}, onState: (s, e) => states.push([s, e?.message]) })
    await vi.waitFor(() => expect(states).toContainEqual(['closed', 'revoked']))
    expect(onUnpaired).toHaveBeenCalled()
  })

  it('does not reconnect a finished log stream', async () => {
    await signIn()
    const events: SseEvent[] = []
    const states: StreamState[] = []
    stop = follow('/logs/deployment?path=x', { reconnect: false, onEvent: (e) => events.push(e), onState: (s) => states.push(s) })
    await vi.waitFor(() => expect(states).toContain('closed'))
    expect(events.map((e) => e.type)).toEqual(['line', 'line', 'end'])
    expect(agent.calls.filter((c) => c.startsWith('GET /logs/deployment'))).toHaveLength(1)
  })

  it('pauses while hidden and resumes when visible', async () => {
    await signIn()
    const states: StreamState[] = []
    stop = follow('/events', { reconnect: true, onEvent: () => {}, onState: (s) => states.push(s) })
    await vi.waitFor(() => expect(states).toContain('open'))
    Object.defineProperty(document, 'visibilityState', { value: 'hidden', configurable: true })
    document.dispatchEvent(new Event('visibilitychange'))
    expect(states.at(-1)).toBe('paused')
    expect(agent.subscribers.size).toBe(0)
    Object.defineProperty(document, 'visibilityState', { value: 'visible', configurable: true })
    document.dispatchEvent(new Event('visibilitychange'))
    await vi.waitFor(() => expect(states.filter((s) => s === 'open')).toHaveLength(2))
  })

  it('does not start while hidden', async () => {
    await signIn()
    Object.defineProperty(document, 'visibilityState', { value: 'hidden', configurable: true })
    const states: StreamState[] = []
    stop = follow('/events', { reconnect: true, onEvent: () => {}, onState: (s) => states.push(s) })
    expect(states).toEqual(['paused'])
    expect(agent.calls).toHaveLength(0)
  })

  it('stop() closes the stream', async () => {
    await signIn()
    const states: StreamState[] = []
    const s = follow('/events', { reconnect: true, onEvent: () => {}, onState: (x) => states.push(x) })
    await vi.waitFor(() => expect(states).toContain('open'))
    s()
    await vi.waitFor(() => expect(agent.subscribers.size).toBe(0))
  })
})

describe('live events', () => {
  it('maps a frame to an event with its type', () => {
    const e = toLiveEvent({ type: 'ban', data: '{"id": "b1", "at": 5, "ip": "1.2.3.4"}' })
    expect(e).toMatchObject({ type: 'ban', id: 'b1', at: 5, ip: '1.2.3.4' })
    expect(toLiveEvent({ type: 'ban', data: 'nope' })).toBeNull()
    expect(toLiveEvent({ type: 'ban', data: '3' })).toBeNull()
  })

  it('knows which data an event makes stale', () => {
    const keys = (type: string, kind?: string) => staleKeys({ type, kind, id: '', at: 0 }).map((k) => k[0])
    expect(keys('ban')).toEqual(expect.arrayContaining(['shield', 'live', 'events-history']))
    expect(keys('dokploy')).toEqual(expect.arrayContaining(['projects', 'deployments']))
    expect(keys('system', 'pair_request')).toContain('devices')
    expect(keys('system', 'service_down')).toEqual(expect.arrayContaining(['uptime', 'incidents']))
    expect(keys('system', 'updates_done')).toContain('updates')
    expect(keys('system', 'vuln_critical')).toContain('vulns')
    expect(keys('system', 'cleanup_done')).toContain('disk')
    expect(keys('system', 'panic_on')).toContain('panic')
    expect(keys('login')).toEqual(['events-history'])
  })
})
