// The mock agent for Vitest. msw/node cannot patch Bun's native fetch (the tests run under `bun`), so this swaps
// globalThis.fetch for a resolver over the same MSW handlers the e2e build uses (msw `getResponse`), with the
// `setupServer` methods the tests need.
import { getResponse, type RequestHandler } from 'msw'
import { handlers as base } from '@/mocks/handlers'

let extra: RequestHandler[] = []
let original: typeof fetch | null = null
let strict = true

async function mockFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const request = input instanceof Request && !init ? input : new Request(input instanceof URL ? input.href : input, init)
  if (request.signal.aborted) throw new DOMException('The operation was aborted.', 'AbortError')
  const response = await getResponse([...extra, ...base], request)
  if (!response) {
    if (strict) throw new TypeError(`Unhandled request in tests: ${request.method} ${request.url}`)
    throw new TypeError('Failed to fetch')
  }
  if (response.type === 'error') throw new TypeError('Failed to fetch')
  if (request.signal.aborted) throw new DOMException('The operation was aborted.', 'AbortError')
  // Abort ends a streaming body like a real network response.
  if (response.body) {
    const reader = response.body.getReader()
    const body = new ReadableStream<Uint8Array>({
      async pull(controller) {
        try {
          const { done, value } = await reader.read()
          if (done) controller.close()
          else controller.enqueue(value)
        } catch (e) {
          controller.error(e)
        }
      },
      cancel: (why) => reader.cancel(why),
    })
    request.signal.addEventListener('abort', () => void reader.cancel().catch(() => {}), { once: true })
    return new Response(body, { status: response.status, statusText: response.statusText, headers: response.headers })
  }
  return response
}

export const server = {
  listen(opts: { onUnhandledRequest?: 'error' | 'bypass' } = {}) {
    strict = opts.onUnhandledRequest !== 'bypass'
    original = globalThis.fetch
    globalThis.fetch = mockFetch as typeof fetch
  },
  use(...handlers: RequestHandler[]) {
    extra = [...handlers, ...extra]
  },
  resetHandlers() {
    extra = []
  },
  close() {
    if (original) globalThis.fetch = original
  },
}
