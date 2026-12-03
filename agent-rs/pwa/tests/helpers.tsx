import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect } from 'vitest'
import { App } from '@/App'
import type { Role } from '@/api/identity'
import { makeQueryClient } from '@/state/query'
import { pairAs } from './pair'

export { pairAs }

/** Renders the whole app at a path, paired as `role` (or unpaired with `role: null`), platform Dokploy by default. */
export async function renderApp(path: string, opts: { role?: Role | null; platform?: 'dokploy' | 'coolify' | 'none' | null } = {}) {
  const role = opts.role === undefined ? 'owner' : opts.role
  if (role) await pairAs(role)
  const platform = opts.platform === undefined ? 'dokploy' : opts.platform
  if (platform) localStorage.setItem('helm.platform', platform)
  const client = makeQueryClient()
  const user = userEvent.setup()
  const view = render(<App client={client} initialPath={path} />)
  return { ...view, user, client }
}

/** Waits for the first load of a screen (its H1). */
export async function heading(name: string | RegExp) {
  return screen.findByRole('heading', { level: 1, name }, { timeout: 5000 })
}

/** Waits until no loading line is left. */
export const settle = () => waitFor(() => expect(screen.queryAllByRole('progressbar')).toHaveLength(0), { timeout: 5000 })
