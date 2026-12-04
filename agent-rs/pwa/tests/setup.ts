// Vitest setup: jest-dom matchers, an in-memory key store instead of IndexedDB, the MSW mock agent on Node, and a
// clean slate between tests.
import '@testing-library/jest-dom/vitest'
import { cleanup, configure } from '@testing-library/react'
import { afterAll, afterEach, beforeAll, beforeEach } from 'vitest'
import { auth } from '@/api/client'
import { memoryKv, useKv } from '@/api/identity'
import { setLang } from '@/lib/i18n'
import { resetAgent } from '@/mocks/agent'
import { server } from './server'

// jsdom has no matchMedia / scrollIntoView; radix and the theme code ask for them.
if (!window.matchMedia) {
  window.matchMedia = (query: string) =>
    ({
      matches: false,
      media: query,
      onchange: null,
      addEventListener: () => {},
      removeEventListener: () => {},
      addListener: () => {},
      removeListener: () => {},
      dispatchEvent: () => false,
    }) as MediaQueryList
}
if (!Element.prototype.scrollIntoView) Element.prototype.scrollIntoView = () => {}
if (!Element.prototype.hasPointerCapture) Element.prototype.hasPointerCapture = () => false
if (!globalThis.ResizeObserver) {
  globalThis.ResizeObserver = class {
    observe() {}
    unobserve() {}
    disconnect() {}
  }
}

// The whole suite runs files in parallel; under that load a first answer can take more than the 1 s default.
configure({ asyncUtilTimeout: 3000 })

beforeAll(() => server.listen({ onUnhandledRequest: 'error' }))
beforeEach(() => {
  useKv(memoryKv())
  resetAgent()
  setLang('en')
  localStorage.clear()
  auth.signer = null
  auth.prefix = ''
  auth.onUnpaired = () => {}
})
afterEach(() => {
  cleanup()
  server.resetHandlers()
})
afterAll(() => server.close())
