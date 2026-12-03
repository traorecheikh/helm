import { screen, waitFor, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { loadSession } from '@/api/identity'
import { agent, now } from '@/mocks/agent'
import { commands, matchCommands } from '@/screens/Search'
import { heading, renderApp } from './helpers'

describe('Settings', () => {
  it('switches the theme and the language', async () => {
    const { user } = await renderApp('/settings')
    await heading('Settings')
    await user.click(screen.getByRole('radio', { name: 'Dark' }))
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark')
    await user.click(screen.getByRole('radio', { name: 'System' }))
    expect(document.documentElement.hasAttribute('data-theme')).toBe(false)
    await user.click(screen.getByRole('radio', { name: 'Français' }))
    await heading('Réglages')
    expect(document.documentElement.lang).toBe('fr')
    expect(screen.getByRole('radio', { name: 'Sombre' })).toBeInTheDocument()
  })

  it('changes the platform', async () => {
    const { user } = await renderApp('/settings')
    await heading('Settings')
    await user.click(screen.getByRole('radio', { name: 'Coolify' }))
    expect(localStorage.getItem('helm.platform')).toBe('coolify')
  })

  it('a member has no owner section', async () => {
    await renderApp('/settings', { role: 'member' })
    await heading('Settings')
    expect(screen.getByText('Member')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Phones/ })).not.toBeInTheDocument()
  })

  it('forgets the server after a confirmation', async () => {
    const { user } = await renderApp('/settings')
    await heading('Settings')
    await user.click(screen.getByRole('button', { name: 'Forget this server' }))
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Forget this server' }))
    await heading('Pair')
    expect(await loadSession()).toBeUndefined()
  })
})

describe('Devices', () => {
  function pending() {
    agent.requests.set('r1', { requestId: 'r1', pubkey: 'x', name: 'Tablet', status: 'pending', deviceId: null, polls: 0 })
  }

  it('approves a waiting phone after comparing its code', async () => {
    pending()
    const { user } = await renderApp('/settings/devices')
    expect(await screen.findByText('Tablet asks for root access')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Approve' }))
    const confirm = await screen.findByRole('alertdialog', { name: 'Approve Tablet?' })
    expect(confirm).toHaveTextContent('AB12C-DE34F')
    await user.click(within(confirm).getByRole('button', { name: 'Approve' }))
    await waitFor(() => expect(agent.requests.get('r1')?.status).toBe('approved'))
    expect(await screen.findByText('Tablet can now use Helm')).toBeInTheDocument()
  })

  it('declines a waiting phone', async () => {
    pending()
    const { user } = await renderApp('/settings/devices')
    await user.click(await screen.findByRole('button', { name: 'Decline' }))
    await waitFor(() => expect(agent.requests.get('r1')?.status).toBe('denied'))
  })

  it('shows the agent message when the request expired', async () => {
    pending()
    agent.fail('POST /devices/approve', 404, 'That request expired or was already handled')
    const { user } = await renderApp('/settings/devices')
    await user.click(await screen.findByRole('button', { name: 'Approve' }))
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Approve' }))
    expect(await screen.findByText('That request expired or was already handled')).toBeInTheDocument()
  })

  it('removes another phone, never this one', async () => {
    agent.devices.set('m1', { deviceId: 'm1', name: 'Old phone', role: 'member', pubkey: 'y', revoked: false, addedAt: now(), lastSeenAt: now() })
    const { user } = await renderApp('/settings/devices')
    expect(await screen.findByText('This phone')).toBeInTheDocument()
    const removes = await screen.findAllByRole('button', { name: 'Remove' })
    expect(removes).toHaveLength(1)
    await user.click(removes[0] as HTMLElement)
    await user.click(within(await screen.findByRole('alertdialog', { name: 'Remove Old phone?' })).getByRole('button', { name: 'Remove' }))
    await waitFor(() => expect(agent.devices.get('m1')?.revoked).toBe(true))
  })

  it('lists recent logins', async () => {
    await renderApp('/settings/devices')
    expect(await screen.findByText('root · publickey')).toBeInTheDocument()
  })

  it('a member gets a calm refusal without calling the agent', async () => {
    await renderApp('/settings/devices', { role: 'member' })
    expect(await screen.findByText('Only the owner phone can see this.')).toBeInTheDocument()
    expect(agent.calls.some((c) => c.startsWith('GET /devices'))).toBe(false)
  })
})

describe('Activity', () => {
  it('lists the audit in plain words', async () => {
    await renderApp('/settings/activity')
    expect(await screen.findByText('Pixel: Banned')).toBeInTheDocument()
    expect(screen.getByText('Refused signature')).toBeInTheDocument()
  })

  it('a member gets a calm refusal', async () => {
    await renderApp('/settings/activity', { role: 'member' })
    expect(await screen.findByText('Only the owner phone can see this.')).toBeInTheDocument()
  })
})

describe('Search', () => {
  it('opens from the dock, filters and goes', async () => {
    const { user } = await renderApp('/')
    await heading('orv-1')
    await user.click(screen.getByRole('button', { name: 'Search' }))
    const box = await screen.findByRole('textbox', { name: 'Search' })
    await user.type(box, 'reboot')
    const results = screen.getByRole('navigation', { name: 'Results' })
    expect(within(results).getByRole('button', { name: 'Updates and reboot' })).toBeInTheDocument()
    await user.type(box, '{Enter}')
    expect(await screen.findByRole('dialog', { name: 'Updates and reboot' })).toBeInTheDocument()
  })

  it('opens an IP address in the shield', async () => {
    const { user } = await renderApp('/')
    await heading('orv-1')
    await user.keyboard('{Control>}k{/Control}')
    await user.type(await screen.findByRole('textbox', { name: 'Search' }), '203.0.113.7{Enter}')
    expect(await screen.findByRole('dialog', { name: '203.0.113.7' })).toBeInTheDocument()
  })

  it('matches words in any order, accents folded', () => {
    const list = commands()
    expect(matchCommands('docker clean', list).map((c) => c.to)).toContain('/server?sheet=disk')
    expect(matchCommands('redemarrer', list).map((c) => c.to)).toContain('/server?sheet=updates')
    expect(matchCommands('zzz', list)).toEqual([])
    expect(matchCommands('', list, 3)).toHaveLength(3)
  })
})

describe('Navigation and deep links', () => {
  it.each([
    ['/bans', /Bans/],
    ['/live', /Live/],
    ['/map', /Map/],
  ])('%s opens the shield tab', async (path, tab) => {
    await renderApp(path)
    await heading('Shield')
    expect(screen.getByRole('tab', { name: tab })).toHaveAttribute('data-state', 'active')
  })

  it('ip?ip= opens the IP sheet', async () => {
    await renderApp('/ip?ip=203.0.113.7')
    expect(await screen.findByRole('dialog', { name: '203.0.113.7' })).toBeInTheDocument()
  })

  it('uptime and devices links', async () => {
    await renderApp('/uptime')
    await heading('Uptime')
  })

  it('an unknown path goes home', async () => {
    await renderApp('/nowhere')
    await heading('orv-1')
  })

  it('the dock moves between tabs', async () => {
    const { user } = await renderApp('/')
    await heading('orv-1')
    await user.click(screen.getByRole('link', { name: 'Shield' }))
    await heading('Shield')
    await user.click(screen.getByRole('link', { name: 'Server' }))
    await heading('Server')
    await user.click(screen.getByRole('link', { name: 'Apps' }))
    await heading('Apps')
    await user.click(screen.getByRole('link', { name: 'Home' }))
    await heading('orv-1')
  })
})
