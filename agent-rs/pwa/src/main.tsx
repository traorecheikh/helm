import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { App } from './App'
import { makeQueryClient } from './state/query'
import './index.css'

async function start() {
  // The e2e build answers the API from MSW in the browser (src/mocks); production never bundles it.
  if (import.meta.env.MODE === 'e2e') {
    const { startMockWorker } = await import('./mocks/browser')
    await startMockWorker()
  }
  const root = document.getElementById('root')
  if (!root) return
  createRoot(root).render(
    <StrictMode>
      <App client={makeQueryClient()} />
    </StrictMode>,
  )
}

void start()
