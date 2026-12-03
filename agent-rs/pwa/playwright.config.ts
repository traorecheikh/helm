import { defineConfig } from '@playwright/test'

// Journeys run against the production-like bundle built with `--mode e2e`: same code, with the mock agent answering
// from the MSW service worker in the browser (src/mocks). Each test gets a fresh browser context, so a fresh identity.
const PORT = 4173

export default defineConfig({
  testDir: 'e2e',
  timeout: 30_000,
  expect: { timeout: 8_000 },
  fullyParallel: true,
  workers: 2,
  retries: 0,
  reporter: [['list']],
  use: {
    browserName: 'chromium',
    baseURL: `http://localhost:${PORT}/helm/`,
    viewport: { width: 400, height: 860 },
    locale: 'en-US',
    trace: 'retain-on-failure',
  },
  webServer: {
    command: `bunx --bun vite build --mode e2e && bunx --bun vite preview --mode e2e --outDir dist-e2e --port ${PORT} --strictPort`,
    url: `http://localhost:${PORT}/helm/`,
    reuseExistingServer: false,
    timeout: 120_000,
  },
})
