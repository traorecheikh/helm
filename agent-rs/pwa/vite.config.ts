/// <reference types="vitest/config" />
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { defineConfig, type Plugin } from 'vite'
import { VitePWA } from 'vite-plugin-pwa'

// The agent serves the app at /helm/ on the same origin as the API, so every API call is relative to the origin root.
const BASE = '/helm/'

// Strict CSP for the built app only (Vite's dev server injects inline scripts).
const CSP =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; " +
  "connect-src 'self'; worker-src 'self'; manifest-src 'self'; base-uri 'self'; form-action 'none'; object-src 'none'"

function csp(): Plugin {
  return {
    name: 'helm-csp',
    apply: 'build',
    transformIndexHtml: () => [{ tag: 'meta', attrs: { 'http-equiv': 'Content-Security-Policy', content: CSP }, injectTo: 'head-prepend' }],
  }
}

// The e2e build only: ship MSW's service worker next to the app, so the mock agent answers in the browser.
function mockWorker(): Plugin {
  return {
    name: 'helm-msw-worker',
    apply: 'build',
    generateBundle() {
      const file = path.resolve(import.meta.dirname, 'node_modules/msw/lib/mockServiceWorker.js')
      this.emitFile({ type: 'asset', fileName: 'mockServiceWorker.js', source: readFileSync(file, 'utf8') })
    },
  }
}

export default defineConfig(({ mode }) => {
  // `--mode e2e` builds the app with the MSW worker in place of the real service worker (one worker per scope).
  const e2e = mode === 'e2e'
  return {
    base: BASE,
    plugins: [
      react(),
      tailwindcss(),
      csp(),
      e2e && mockWorker(),
      VitePWA({
        disable: e2e,
        registerType: 'autoUpdate',
        injectRegister: 'script-defer',
        strategies: 'generateSW',
        includeAssets: ['icon.svg', 'apple-touch-icon.png', 'icon-192.png', 'icon-512.png', 'icon-maskable-512.png'],
        manifest: {
          id: BASE,
          name: 'Helm',
          short_name: 'Helm',
          description: 'Your server in your pocket: apps, deploys, shield and health.',
          lang: 'en',
          start_url: BASE,
          scope: BASE,
          display: 'standalone',
          orientation: 'portrait',
          background_color: '#FAF5F8',
          theme_color: '#D11D90',
          icons: [
            { src: 'icon-192.png', sizes: '192x192', type: 'image/png' },
            { src: 'icon-512.png', sizes: '512x512', type: 'image/png' },
            { src: 'icon-maskable-512.png', sizes: '512x512', type: 'image/png', purpose: 'maskable' },
            { src: 'icon.svg', sizes: 'any', type: 'image/svg+xml' },
          ],
        },
        workbox: {
          globPatterns: ['**/*.{js,css,html,svg,png,woff2,webmanifest}'],
          navigateFallback: `${BASE}index.html`,
          navigateFallbackAllowlist: [/^\/helm\//],
          cleanupOutdatedCaches: true,
          clientsClaim: true,
          skipWaiting: true,
          runtimeCaching: [
            {
              // API reads: network first, a short cache for offline. Workbox only caches GET; POST/PUT never reach a cache.
              urlPattern: ({ url, request, sameOrigin }) =>
                sameOrigin &&
                request.method === 'GET' &&
                // Never cached: streams, pairing, health and the app itself. Inlined because Workbox serialises
                // this function into the worker, so it cannot close over a constant.
                !/^\/(events|logs|pair|health|helm)(\/|$)/.test(url.pathname) &&
                !(request.headers.get('accept') ?? '').includes('text/event-stream'),
              handler: 'NetworkFirst',
              method: 'GET',
              options: {
                cacheName: 'helm-api',
                networkTimeoutSeconds: 4,
                expiration: { maxEntries: 200, maxAgeSeconds: 300 },
                cacheableResponse: { statuses: [200] },
              },
            },
          ],
        },
      }),
    ],
    resolve: { alias: { '@': path.resolve(import.meta.dirname, 'src') } },
    build: {
      outDir: e2e ? 'dist-e2e' : 'dist',
      sourcemap: false,
      chunkSizeWarningLimit: 900,
      // Fonts stay files: the CSP (font-src 'self', and the agent's header) refuses `data:` fonts, which Vite would
      // otherwise inline for the small subsets.
      assetsInlineLimit: (file: string) => (/\.(woff2?|ttf|otf)$/.test(file) ? false : undefined),
    },
    preview: { port: 4173, strictPort: true },
    test: {
      environment: 'jsdom',
      include: ['tests/**/*.test.{ts,tsx}'],
      setupFiles: ['tests/setup.ts'],
      restoreMocks: true,
      testTimeout: 15000,
    },
  }
})
