import { screen, waitFor, within } from '@testing-library/react'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { agent, now } from '@/mocks/agent'
import * as D from '@/mocks/data'
import { mergeEvents, problems } from '@/screens/Home'
import { heading, renderApp } from './helpers'
import { server } from './server'

describe('Home', () => {
  it('shows the calm sentence, the pulse and the latest events', async () => {
    await renderApp('/')
    await heading('orv-1')
    expect(await screen.findByText('All running. Nothing needs you right now.')).toBeInTheDocument()
    expect(screen.getByRole('meter', { name: 'CPU' })).toHaveAttribute('aria-valuenow', '13')
    expect(screen.getByRole('meter', { name: 'Disk' })).toBeInTheDocument()
    expect(await screen.findByText('Banned 203.0.113.7')).toBeInTheDocument()
    expect(screen.getByText('karma is back')).toBeInTheDocument()
  })

  it('shows a loading line first', async () => {
    server.use(http.get('*/stats', () => new Promise<Response>(() => {})))
    await renderApp('/')
    expect(await screen.findAllByRole('progressbar')).not.toHaveLength(0)
  })

  it('shows the cause and a retry when the agent fails, then recovers', async () => {
    agent.fail('GET /stats', 500, 'The agent hit an internal error, it was logged', 1)
    const { user } = await renderApp('/')
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('The agent hit an internal error, it was logged')
    await user.click(within(alert).getByRole('button', { name: 'Try again' }))
    await heading('orv-1')
  })

  it('shows the rate limit message (429)', async () => {
    agent.fail('GET /stats', 429, 'Too many requests, slow down')
    await renderApp('/')
    expect(await screen.findByText('Too many requests, slow down')).toBeInTheDocument()
  })

  it('says when nothing happened recently', async () => {
    server.use(http.get('*/events/history', () => HttpResponse.json([])))
    await renderApp('/')
    expect(await screen.findByText('Nothing happened recently.')).toBeInTheDocument()
  })

  it('tells the owner a phone waits for approval and opens the devices screen', async () => {
    agent.requests.set('r1', { requestId: 'r1', pubkey: 'x', name: 'Tablet', status: 'pending', deviceId: null, polls: 0 })
    const { user } = await renderApp('/')
    const notice = await screen.findByText('Tablet asks to join. Code AB12C-DE34F')
    await user.click(within(notice.closest('[role="alert"]') as HTMLElement).getByRole('button', { name: 'Open' }))
    await heading('Phones')
  })

  it('a member never asks for /devices', async () => {
    await renderApp('/', { role: 'member' })
    await heading('orv-1')
    await screen.findByText('All running. Nothing needs you right now.')
    expect(agent.calls.some((c) => c.startsWith('GET /devices'))).toBe(false)
  })

  it('adds live events at the top as they arrive', async () => {
    await renderApp('/')
    await heading('orv-1')
    await waitFor(() => expect(agent.subscribers.size).toBe(1))
    expect(await screen.findByRole('img', { name: 'Live' })).toBeInTheDocument()
    agent.emit('system', { kind: 'service_down', title: 'karma went down', titleFr: 'karma est tombé', service: 'karma' })
    expect(await screen.findByText('karma went down')).toBeInTheDocument()
  })

  it('opens the incidents sheet from the bell', async () => {
    const { user } = await renderApp('/')
    await heading('orv-1')
    await user.click(screen.getByRole('button', { name: 'Incidents' }))
    const dialog = await screen.findByRole('dialog', { name: 'Incidents' })
    expect(await within(dialog).findByText('karma went down')).toBeInTheDocument()
  })

  it('the incidents sheet has an empty state', async () => {
    server.use(http.get('*/incidents', () => HttpResponse.json([])))
    await renderApp('/?sheet=alerts')
    expect(await screen.findByText('No incidents in the last 30 days.')).toBeInTheDocument()
  })
})

describe('problems()', () => {
  it('is empty when all is well', () => {
    expect(problems({ stats: D.stats(), uptime: D.uptime(), host: D.host(), panic: { active: false, enforced: false } })).toEqual([])
  })

  it('lists phones, downs, lockdown, disk, memory and reboot, urgent first', () => {
    const stats = { ...D.stats(), diskUsedBytes: 75_000_000_000, memUsedBytes: 7_500_000_000 }
    const uptime = { ...D.uptime(), services: [{ ...(D.uptime().services[0] as NonNullable<ReturnType<typeof D.uptime>['services'][0]>), current: 'down' }] }
    const list = problems({
      stats,
      uptime,
      host: { ...D.host(), rebootRequired: true },
      panic: { active: true, enforced: true, until: now() + 600 },
      devices: { devices: [], pending: [{ requestId: 'r', fingerprint: 'AAAAA-BBBBB', deviceName: null }] },
    })
    expect(list.map((p) => p.id)).toEqual(['pair-r', 'down-karma', 'panic', 'disk', 'mem', 'reboot'])
    expect(list.find((p) => p.id === 'disk')?.tone).toBe('signal')
    expect(list[0]?.text).toBe('A phone asks to join. Code AAAAA-BBBBB')
  })

  it('warns at 80% disk, signals at 90%', () => {
    const at = (used: number) => problems({ stats: { ...D.stats(), diskUsedBytes: used * 800_000_000 } }).find((p) => p.id === 'disk')?.tone
    expect(at(79)).toBeUndefined()
    expect(at(85)).toBe('warn')
    expect(at(95)).toBe('signal')
  })
})

describe('mergeEvents', () => {
  it('drops duplicates and sorts newest first', () => {
    const a = { type: 'ban', id: 'a', at: 2 }
    const b = { type: 'ban', id: 'b', at: 3 }
    expect(mergeEvents([a], [a, b]).map((e) => e.id)).toEqual(['b', 'a'])
  })
})
