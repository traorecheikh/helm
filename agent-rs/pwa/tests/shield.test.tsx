import { screen, waitFor, within } from '@testing-library/react'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { loadSession } from '@/api/identity'
import { agent } from '@/mocks/agent'
import { heading, renderApp } from './helpers'
import { server } from './server'

describe('Shield', () => {
  it('shows who is knocking now and the total of bans', async () => {
    await renderApp('/shield')
    await heading('Shield')
    expect(await screen.findByText('2 addresses banned')).toBeInTheDocument()
    expect(await screen.findByRole('button', { name: /192\.0\.2\.99/ })).toHaveTextContent('54 requests')
  })

  it('shows what the scanners look for and the paths that answered them', async () => {
    await renderApp('/shield')
    expect(await screen.findByText('What they look for (7 days)')).toBeInTheDocument()
    expect(screen.getByText(/1 paths answered a scanner/)).toBeInTheDocument()
    expect(screen.getByText('WordPress logins')).toBeInTheDocument()
    expect(screen.getByText('iris.example.com/.env')).toBeInTheDocument()
  })

  it('hides the probes when there are none', async () => {
    server.use(http.get('*/probes', () => HttpResponse.json({ total: 0, categories: [], exposedCount: 0 })))
    await renderApp('/shield')
    expect(await screen.findByRole('button', { name: /192\.0\.2\.99/ })).toBeInTheDocument()
    expect(screen.queryByText('What they look for (7 days)')).not.toBeInTheDocument()
  })

  it('has an empty live list', async () => {
    server.use(http.get('*/security/live', () => HttpResponse.json([])))
    await renderApp('/shield')
    expect(await screen.findByText('Nobody is knocking right now.')).toBeInTheDocument()
  })

  it('lists bans by source', async () => {
    const { user } = await renderApp('/shield?tab=bans')
    expect(await screen.findByRole('button', { name: /203\.0\.113\.7.*SSH brute force/ })).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /198\.51\.100\.23/ }))
    expect(await screen.findByRole('dialog', { name: '198.51.100.23' })).toBeInTheDocument()
  })

  it('bans an address for 24 h, then unbans it', async () => {
    const { user } = await renderApp('/shield?ip=192.0.2.99')
    const dialog = await screen.findByRole('dialog', { name: '192.0.2.99' })
    await user.click(await within(dialog).findByRole('button', { name: 'Ban for 24 h' }))
    expect(await screen.findByText('Banned 192.0.2.99')).toBeInTheDocument()
    expect(agent.bodies.get('POST /shield/ban')).toEqual({ ip: '192.0.2.99', duration: '24h' })
    expect(agent.bans.has('192.0.2.99')).toBe(true)
    await user.click(await within(dialog).findByRole('button', { name: 'Unban' }))
    expect(await screen.findByText('Unbanned 192.0.2.99')).toBeInTheDocument()
    expect(agent.bans.has('192.0.2.99')).toBe(false)
  })

  it('a permanent ban needs a confirmation and sends confirmPermanent', async () => {
    const { user } = await renderApp('/shield?ip=192.0.2.99')
    const dialog = await screen.findByRole('dialog', { name: '192.0.2.99' })
    await user.click(await within(dialog).findByRole('button', { name: 'Ban for good' }))
    const confirm = await screen.findByRole('alertdialog', { name: 'Ban 192.0.2.99 for good?' })
    await user.click(within(confirm).getByRole('button', { name: 'Ban for good' }))
    await waitFor(() => expect(agent.bodies.get('POST /shield/ban')).toEqual({ ip: '192.0.2.99', duration: 'permanent', confirmPermanent: true }))
  })

  it('offers to confirm a ban on the own network', async () => {
    agent.fail('POST /shield/ban', 400, 'This IP is on the same network as one of your devices. Confirm on the IP screen to ban it anyway.', 1)
    const { user } = await renderApp('/shield?ip=192.0.2.99')
    const dialog = await screen.findByRole('dialog', { name: '192.0.2.99' })
    await user.click(await within(dialog).findByRole('button', { name: 'Ban for 24 h' }))
    await user.click(await within(dialog).findByRole('button', { name: 'I understand, allow banning it' }))
    await user.click(within(dialog).getByRole('button', { name: 'Ban for 24 h' }))
    await waitFor(() => expect(agent.bodies.get('POST /shield/ban')).toEqual({ ip: '192.0.2.99', duration: '24h', confirmOwnNetwork: true }))
  })

  it('always allows an address after a confirmation', async () => {
    const { user } = await renderApp('/shield?ip=192.0.2.99')
    const dialog = await screen.findByRole('dialog', { name: '192.0.2.99' })
    await user.click(await within(dialog).findByRole('button', { name: 'Always allow' }))
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Always allow' }))
    await waitFor(() => expect(agent.allowed.has('192.0.2.99')).toBe(true))
  })

  it('looks up an IPv6 address and shows the agent error for a bad one', async () => {
    const { user } = await renderApp('/shield')
    await heading('Shield')
    await user.type(screen.getByRole('textbox', { name: 'Look up an IP address' }), '2001:db8::1{Enter}')
    expect(await screen.findByRole('dialog', { name: '2001:db8::1' })).toBeInTheDocument()
    expect(agent.calls).toContain('GET /shield/ip/2001:db8::1')
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    await user.clear(screen.getByRole('textbox', { name: 'Look up an IP address' }))
    await user.type(screen.getByRole('textbox', { name: 'Look up an IP address' }), 'nope{Enter}')
    expect(await screen.findByText("'nope' does not appear to be an IPv4 or IPv6 address")).toBeInTheDocument()
  })

  it('a member sees no actions in the IP sheet and no Log tab', async () => {
    await renderApp('/shield?ip=203.0.113.7', { role: 'member' })
    const dialog = await screen.findByRole('dialog', { name: '203.0.113.7' })
    expect(await within(dialog).findByText('SSH brute force')).toBeInTheDocument()
    expect(within(dialog).queryByRole('button', { name: /Unban|Ban/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('tab', { name: 'Log' })).not.toBeInTheDocument()
  })

  it('an owner action refused with 403 turns this phone into a member', async () => {
    agent.fail('POST /shield/unban', 403, 'Only the owner phone can do this')
    const { user } = await renderApp('/shield?ip=203.0.113.7')
    const dialog = await screen.findByRole('dialog', { name: '203.0.113.7' })
    await user.click(await within(dialog).findByRole('button', { name: 'Unban' }))
    expect(await screen.findByText('Only the owner phone can do this')).toBeInTheDocument()
    await waitFor(() => expect(within(dialog).queryByRole('button', { name: 'Unban' })).not.toBeInTheDocument())
    expect((await loadSession())?.role).toBe('member')
  })

  it('shows the owner-only log', async () => {
    await renderApp('/shield?tab=log')
    expect(await screen.findByRole('button', { name: /203\.0\.113\.7.*banned/ })).toBeInTheDocument()
  })

  it('a 403 on an owner-only read shows a calm line', async () => {
    agent.fail('GET /security/log', 403, 'Only the owner phone can do this')
    await renderApp('/shield?tab=log')
    expect(await screen.findByText('Only the owner phone can see this.')).toBeInTheDocument()
  })
})

describe('Shield rules: lockdown, origin lock, low trust', () => {
  it('locks down after a confirmation and ends it', async () => {
    const { user } = await renderApp('/shield?tab=rules')
    await user.click(await screen.findByRole('radio', { name: '15 min' }))
    await user.click(screen.getByRole('button', { name: 'Lock down' }))
    const confirm = await screen.findByRole('alertdialog', { name: 'Lock the server down?' })
    expect(confirm).toHaveTextContent('For 15 min')
    await user.click(within(confirm).getByRole('button', { name: 'Lock down' }))
    await waitFor(() => expect(agent.bodies.get('POST /shield/panic')).toEqual({ minutes: 15 }))
    expect((await screen.findAllByText(/Lockdown is on until/)).length).toBeGreaterThan(0)
    await user.click(await screen.findByRole('button', { name: 'End now' }))
    await waitFor(() => expect(agent.bodies.get('POST /shield/panic')).toEqual({ minutes: 0 }))
    expect(await screen.findByText('Lockdown ended. Every country can reach the server again.')).toBeInTheDocument()
  })

  it('a member sees the lockdown state without the buttons', async () => {
    agent.panicUntil = Math.floor(Date.now() / 1000) + 600
    await renderApp('/shield?tab=rules', { role: 'member' })
    expect(await screen.findByText(/Lockdown is on until/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'End now' })).not.toBeInTheDocument()
    expect(await screen.findByRole('switch', { name: /Origin lock/ })).toBeDisabled()
  })

  it('toggles the origin lock and low trust', async () => {
    const { user } = await renderApp('/shield?tab=rules')
    await user.click(await screen.findByRole('switch', { name: /Origin lock/ }))
    await waitFor(() => expect(agent.originLock).toBe(true))
    await user.click(screen.getByRole('switch', { name: /Strict with risky networks/ }))
    await waitFor(() => expect(agent.lowTrust).toBe(true))
  })
})

describe('Shield map', () => {
  it('blocks a country and keeps the own country allowed', async () => {
    const { user } = await renderApp('/shield?tab=map')
    expect(await screen.findByRole('switch', { name: /France/ })).toBeDisabled()
    await user.click(screen.getByRole('switch', { name: /China/ }))
    await waitFor(() => expect(agent.blocked).toEqual(['CN']))
    expect(agent.bodies.get('POST /geo/block')).toEqual({ countries: ['CN'], continents: [] })
    expect(await screen.findByText('Country blocks updated')).toBeInTheDocument()
  })

  it('shows the agent refusal', async () => {
    agent.fail('POST /geo/block', 400, 'Not applied by the firewall')
    const { user } = await renderApp('/shield?tab=map')
    await user.click(await screen.findByRole('switch', { name: /China/ }))
    expect(await screen.findByText('Not applied by the firewall')).toBeInTheDocument()
  })
})
