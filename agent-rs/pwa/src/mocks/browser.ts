// The e2e build only (vite --mode e2e): the mock agent answers in the browser through the MSW service worker, and
// Playwright drives it through `window.helmMock`.
import { setupWorker } from 'msw/browser'
import { agent, resetAgent } from './agent'
import { handlers } from './handlers'

declare global {
  interface Window {
    helmMock?: { agent: typeof agent; reset: typeof resetAgent }
  }
}

export async function startMockWorker(): Promise<void> {
  const worker = setupWorker(...handlers)
  window.helmMock = { agent, reset: resetAgent }
  await worker.start({
    serviceWorker: { url: `${import.meta.env.BASE_URL}mockServiceWorker.js`, options: { scope: import.meta.env.BASE_URL } },
    onUnhandledFrame: 'bypass',
    quiet: true,
  })
}
