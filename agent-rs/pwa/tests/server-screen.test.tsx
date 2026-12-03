import { screen, waitFor, within } from '@testing-library/react'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { agent } from '@/mocks/agent'
import { heading, renderApp } from './helpers'
import { server } from './server'

const sheet = (name: string) => screen.findByRole('dialog', { name })

describe('Server', () => {
  it('shows the machine and the health rows', async () => {
    const { user } = await renderApp('/server')
    await heading('Server')
    expect(await screen.findByRole('meter', { name: 'Memory' })).toBeInTheDocument()
    expect(await screen.findByRole('button', { name: /Updates and reboot 3 waiting/ })).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /^Certificates/ }))
    const d = await sheet('Certificates')
    expect(await within(d).findByText('karma.example.com')).toBeInTheDocument()
  })

  it('hides leaked secrets from a member', async () => {
    await renderApp('/server', { role: 'member' })
    await heading('Server')
    expect(screen.queryByRole('button', { name: /Leaked secrets/ })).not.toBeInTheDocument()
  })

  it('shows the error of the stats with a retry', async () => {
    agent.fail('GET /stats', 503, 'Busy, try again')
    await renderApp('/server')
    expect(await screen.findByText('Busy, try again')).toBeInTheDocument()
  })
})

describe('Updates and reboot', () => {
  it('installs updates and switches the automatic reboot (owner)', async () => {
    const { user } = await renderApp('/server?sheet=updates')
    const d = await sheet('Updates and reboot')
    expect(await within(d).findByText('openssl')).toBeInTheDocument()
    await user.click(within(d).getByRole('button', { name: 'Install updates' }))
    expect(await screen.findByText('Updates are installing. This screen updates by itself.')).toBeInTheDocument()
    expect(agent.calls).toContain('POST /updates/install')
    await user.click(within(d).getByRole('switch', { name: /Reboot by itself/ }))
    await waitFor(() => expect(agent.autoReboot).toBe(true))
    expect(agent.bodies.get('PUT /updates/settings')).toEqual({ autoReboot: true })
  })

  it('plans a reboot at the quiet hour and cancels it', async () => {
    const { user } = await renderApp('/server?sheet=updates')
    const d = await sheet('Updates and reboot')
    await user.click(await within(d).findByRole('button', { name: 'Reboot at the quiet hour' }))
    await waitFor(() => expect(agent.bodies.get('POST /reboot/schedule')).toEqual({ at: 'quiet' }))
    await user.click(await within(d).findByRole('button', { name: 'Cancel the reboot' }))
    expect(await screen.findByText('Reboot cancelled')).toBeInTheDocument()
  })

  it('reboot now needs a confirmation', async () => {
    const { user } = await renderApp('/server?sheet=updates')
    const d = await sheet('Updates and reboot')
    await user.click(await within(d).findByRole('button', { name: 'Reboot now' }))
    await user.click(within(await screen.findByRole('alertdialog', { name: 'Reboot now?' })).getByRole('button', { name: 'Reboot now' }))
    await waitFor(() => expect(agent.bodies.get('POST /reboot/schedule')).toEqual({ at: 'now' }))
  })

  it('a member reads but cannot act', async () => {
    await renderApp('/server?sheet=updates', { role: 'member' })
    const d = await sheet('Updates and reboot')
    expect(await within(d).findByText('openssl')).toBeInTheDocument()
    expect(within(d).queryByRole('button', { name: 'Install updates' })).not.toBeInTheDocument()
  })

  it('shows the refusal when a deploy is running', async () => {
    agent.fail('POST /updates/install', 400, 'A deployment or update is running, try again after it finishes')
    const { user } = await renderApp('/server?sheet=updates')
    const d = await sheet('Updates and reboot')
    await user.click(await within(d).findByRole('button', { name: 'Install updates' }))
    expect(await screen.findByText('A deployment or update is running, try again after it finishes')).toBeInTheDocument()
  })
})

describe('Health sheets', () => {
  it('DNS marks a domain that points elsewhere', async () => {
    await renderApp('/server?sheet=dns')
    const d = await sheet('DNS')
    expect(await within(d).findByText('Points elsewhere')).toBeInTheDocument()
  })

  it('Mail has an empty state', async () => {
    await renderApp('/server?sheet=mail')
    const d = await sheet('Mail')
    expect(await within(d).findByText('No mail server found.')).toBeInTheDocument()
  })

  it('Websites list the traffic', async () => {
    await renderApp('/server?sheet=web')
    expect(await within(await sheet('Websites')).findByText(/12,000 requests/)).toBeInTheDocument()
  })

  it('Websites open one site in detail and come back', async () => {
    const { user } = await renderApp('/server?sheet=web')
    const d = await sheet('Websites')
    await user.click(await within(d).findByRole('button', { name: /karma\.example\.com/ }))
    expect(await within(d).findByRole('heading', { name: 'karma.example.com' })).toBeInTheDocument()
    expect(within(d).getByText('Most visited')).toBeInTheDocument()
    expect(within(d).getByText('/search')).toBeInTheDocument()
    expect(within(d).getByText('900 ms')).toBeInTheDocument()
    await user.click(within(d).getByRole('button', { name: 'All sites' }))
    expect(await within(d).findByRole('button', { name: /karma\.example\.com/ })).toBeInTheDocument()
  })

  it('a site without traffic says Not found', async () => {
    server.use(http.get('*/web', () => HttpResponse.json([{ host: 'quiet.example.com', requests: 0, requestsPerMin: [], errors5xx: 0, errorRate: 0, p50Ms: 0, p95Ms: 0, uniqueVisitors: 0, topPaths: [], slowestPaths: [], countries: [] }])))
    const { user } = await renderApp('/server?sheet=web')
    const d = await sheet('Websites')
    await user.click(await within(d).findByRole('button', { name: /quiet\.example\.com/ }))
    expect(await within(d).findByText('Not found')).toBeInTheDocument()
  })

  it('Leaked secrets (owner)', async () => {
    await renderApp('/server?sheet=secrets')
    expect(await within(await sheet('Leaked secrets')).findByText('AWS access key')).toBeInTheDocument()
  })

  it('Log watch settings (owner)', async () => {
    const { user } = await renderApp('/server?sheet=logs')
    const d = await sheet('Log watch')
    await user.click(await within(d).findByRole('radio', { name: '50' }))
    await waitFor(() => expect(agent.logwatch).toEqual({ enabled: true, burst: 50 }))
    await user.click(within(d).getByRole('switch', { name: /Watch the logs/ }))
    await waitFor(() => expect(agent.logwatch.enabled).toBe(false))
  })

  it('Scheduled jobs link to the service', async () => {
    const { user } = await renderApp('/server?sheet=jobs')
    await user.click(await within(await sheet('Scheduled jobs')).findByRole('button', { name: /karma/ }))
    await heading('karma')
  })

  it('Config changes show a diff (owner)', async () => {
    const { user } = await renderApp('/server?sheet=files')
    const d = await sheet('Config changes')
    await user.click(await within(d).findByRole('button', { name: /\+1 −1/ }))
    expect(await within(d).findByText('"log-driver": "local"', { exact: false })).toBeInTheDocument()
    expect(agent.calls.some((c) => c.startsWith('GET /watchdog/diff?path=%2Fetc%2Fdocker%2Fdaemon.json&a=a1&b=b2'))).toBe(true)
  })

  it('Disk cleanup asks first, then frees space', async () => {
    const { user } = await renderApp('/server?sheet=disk')
    const d = await sheet('Disk')
    await user.click(await within(d).findByRole('switch', { name: /Build cache/ }))
    await user.click(within(d).getByRole('button', { name: /^Clean / }))
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Clean' }))
    await waitFor(() => expect(agent.bodies.get('POST /disk/clean')).toEqual({ items: ['images'] }))
    expect(await screen.findByText(/Freed 4\.8/)).toBeInTheDocument()
  })

  it('Docker clean goes through Dokploy after a confirmation', async () => {
    const { user } = await renderApp('/server?sheet=docker')
    const d = await sheet('Docker')
    await user.click(await within(d).findByRole('button', { name: 'Clean Docker' }))
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Clean Docker' }))
    await waitFor(() => expect(agent.calls).toContain('POST /dokploy/settings.cleanAll'))
  })

  it('Vulnerabilities: counts and a scan (owner)', async () => {
    const { user } = await renderApp('/server?sheet=audit')
    const d = await sheet('Vulnerabilities')
    expect(await within(d).findByText('1 / 2')).toBeInTheDocument()
    await user.click(within(d).getByRole('button', { name: 'Scan now' }))
    expect(await screen.findByText('Scan started. This screen updates by itself.')).toBeInTheDocument()
  })

  it('Vulnerabilities: a scan that already runs is refused with the agent message', async () => {
    agent.fail('POST /vulns/run', 400, 'A scan is already running')
    const { user } = await renderApp('/server?sheet=audit')
    await user.click(await within(await sheet('Vulnerabilities')).findByRole('button', { name: 'Scan now' }))
    expect(await screen.findByText('A scan is already running')).toBeInTheDocument()
  })
})

describe('Uptime, containers, host', () => {
  it('draws 60 day bars and copies an incident line', async () => {
    const { user } = await renderApp('/server/uptime')
    await heading('Uptime')
    expect(await screen.findByRole('img', { name: /karma: 99\.96% over 60 days/ })).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Copy' }))
    expect(await screen.findByRole('button', { name: 'Copied' })).toBeInTheDocument()
  })

  it('uptime empty state', async () => {
    server.use(http.get('*/uptime', () => HttpResponse.json({ services: [], since: '2025-01-01' })))
    await renderApp('/server/uptime')
    expect(await screen.findByText('No site is watched yet.')).toBeInTheDocument()
  })

  it('lists containers, biggest first', async () => {
    await renderApp('/server/containers')
    await heading('Containers')
    const web = await screen.findByText('karma-web-1')
    const db = screen.getByText('karma-db-1')
    expect(web.compareDocumentPosition(db) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(screen.getByText('2 running')).toBeInTheDocument()
    expect(screen.getByText(/2 restarts/)).toBeInTheDocument()
  })

  it('shows the host', async () => {
    await renderApp('/server/host')
    expect(await screen.findByText('dockerd')).toBeInTheDocument()
    expect(screen.getByText('0.42 · 0.38 · 0.30')).toBeInTheDocument()
  })
})
