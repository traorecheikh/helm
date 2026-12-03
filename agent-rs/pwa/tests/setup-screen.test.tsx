import { screen, waitFor } from '@testing-library/react'
import { http, HttpResponse } from 'msw'
import { describe, expect, it, vi } from 'vitest'
import { loadPending, loadSession, savePending } from '@/api/identity'
import { agent, now, PAIR_CODE } from '@/mocks/agent'
import { defaultName } from '@/screens/Setup'
import { heading, renderApp } from './helpers'
import { server } from './server'

function ownerExists() {
  agent.devices.set('owner-1', { deviceId: 'owner-1', name: 'Owner', role: 'owner', pubkey: 'x', revoked: false, addedAt: now(), lastSeenAt: now() })
}

describe('Setup: first phone (claim with the pairing code)', () => {
  it('pairs as owner with the right code, then asks for the platform', async () => {
    const { user } = await renderApp('/', { role: null, platform: null })
    await heading('Pair')
    expect(screen.getByText(/cat \/etc\/helm-agent\/pair-code/)).toBeInTheDocument()
    const button = screen.getByRole('button', { name: 'Pair this phone' })
    expect(button).toBeDisabled()
    await user.type(screen.getByLabelText('Pairing code'), PAIR_CODE.toLowerCase())
    await user.clear(screen.getByLabelText('Name of this phone'))
    await user.type(screen.getByLabelText('Name of this phone'), 'My laptop')
    await user.click(button)
    await heading('Your apps')
    const session = await loadSession()
    expect(session).toMatchObject({ role: 'owner', name: 'My laptop' })
    expect(agent.devices.get(session?.deviceId ?? '')?.role).toBe('owner')
    // The platform comes preselected from /capabilities.
    await waitFor(() => expect(screen.getByRole('radio', { name: 'Dokploy' })).toHaveAttribute('aria-checked', 'true'))
    await user.click(screen.getByRole('radio', { name: 'None' }))
    await user.click(screen.getByRole('button', { name: 'Continue' }))
    await heading('orv-1')
    expect(localStorage.getItem('helm.platform')).toBe('none')
    expect(screen.queryByRole('link', { name: 'Apps' })).not.toBeInTheDocument()
  })

  it('says so when the code is wrong', async () => {
    const { user } = await renderApp('/', { role: null })
    await heading('Pair')
    await user.type(screen.getByLabelText('Pairing code'), 'WRONG')
    await user.click(screen.getByRole('button', { name: 'Pair this phone' }))
    expect(await screen.findByText('That pairing code is not right. Read it again on the server.')).toBeInTheDocument()
    expect(await loadSession()).toBeUndefined()
  })

  it('shows the 429 message of the agent', async () => {
    agent.fail('POST /pair/claim', 429, 'Too many wrong codes from this address, wait 15 minutes')
    const { user } = await renderApp('/', { role: null })
    await heading('Pair')
    await user.type(screen.getByLabelText('Pairing code'), 'X')
    await user.click(screen.getByRole('button', { name: 'Pair this phone' }))
    expect(await screen.findByText('Too many wrong codes from this address, wait 15 minutes')).toBeInTheDocument()
  })

  it('switches to the request flow when someone claimed first (409)', async () => {
    const { user } = await renderApp('/', { role: null })
    await heading('Pair')
    ownerExists()
    await user.type(screen.getByLabelText('Pairing code'), PAIR_CODE)
    await user.click(screen.getByRole('button', { name: 'Pair this phone' }))
    expect(await screen.findByRole('button', { name: 'Ask the owner' })).toBeInTheDocument()
    expect(screen.getByText('This server already has an owner. Ask them to approve this phone.')).toBeInTheDocument()
  })

  it('offers a retry when the agent does not answer', async () => {
    server.use(http.get('*/health', () => HttpResponse.error()))
    const { user } = await renderApp('/', { role: null })
    await heading('Connect')
    expect(await screen.findByRole('alert')).toHaveTextContent('The agent did not answer. Check the connection.')
    server.resetHandlers()
    await user.click(screen.getByRole('button', { name: 'Try again' }))
    await heading('Pair')
  })
})

describe('Setup: second phone (request, then wait for the owner)', () => {
  it('shows the fingerprint and becomes a member once approved', async () => {
    ownerExists()
    const { user } = await renderApp('/', { role: null, platform: null })
    await user.click(await screen.findByRole('button', { name: 'Ask the owner' }))
    await heading('Waiting')
    const pending = await loadPending()
    expect(pending?.fingerprint).toMatch(/^[0-9A-F]{5}-[0-9A-F]{5}$/)
    expect(screen.getByText(pending?.fingerprint ?? '-')).toBeInTheDocument()
    agent.approve(pending?.requestId)
    await heading('Your apps')
    expect(await loadSession()).toMatchObject({ role: 'member' })
    expect(await loadPending()).toBeUndefined()
  }, 15000)

  it('resumes a waiting request after a reload', async () => {
    ownerExists()
    agent.requests.set('r1', { requestId: 'r1', pubkey: 'x', name: 'Tab', status: 'pending', deviceId: null, polls: 0 })
    await savePending({ requestId: 'r1', fingerprint: 'AAAAA-BBBBB', name: 'Tab' })
    await renderApp('/', { role: null })
    await heading('Waiting')
    expect(screen.getByText('AAAAA-BBBBB')).toBeInTheDocument()
    await waitFor(() => expect(agent.requests.get('r1')?.polls).toBeGreaterThan(0))
  })

  it('goes back when the owner declines', async () => {
    ownerExists()
    agent.requests.set('r1', { requestId: 'r1', pubkey: 'x', name: 'Tab', status: 'denied', deviceId: null, polls: 0 })
    await savePending({ requestId: 'r1', fingerprint: 'AAAAA-BBBBB', name: 'Tab' })
    await renderApp('/', { role: null })
    expect(await screen.findByText('The owner declined this request.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Ask the owner' })).toBeInTheDocument()
    expect(await loadPending()).toBeUndefined()
  })

  it('goes back when the request expired or is unknown', async () => {
    ownerExists()
    await savePending({ requestId: 'gone', fingerprint: 'AAAAA-BBBBB', name: 'Tab' })
    await renderApp('/', { role: null })
    expect(await screen.findByText('This request expired. Ask again.')).toBeInTheDocument()
  })

  it('keeps waiting through a rate limit', async () => {
    ownerExists()
    agent.requests.set('r1', { requestId: 'r1', pubkey: 'x', name: 'Tab', status: 'pending', deviceId: null, polls: 0 })
    await savePending({ requestId: 'r1', fingerprint: 'AAAAA-BBBBB', name: 'Tab' })
    agent.fail('GET /pair/status', 429, 'Too many pairing attempts, wait a minute')
    await renderApp('/', { role: null })
    expect(await screen.findByText('Too many pairing attempts, wait a minute')).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Waiting' })).toBeInTheDocument()
  })

  it('cancel drops the request', async () => {
    ownerExists()
    agent.requests.set('r1', { requestId: 'r1', pubkey: 'x', name: 'Tab', status: 'pending', deviceId: null, polls: 0 })
    await savePending({ requestId: 'r1', fingerprint: 'AAAAA-BBBBB', name: 'Tab' })
    const { user } = await renderApp('/', { role: null })
    await heading('Waiting')
    await user.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(await screen.findByRole('button', { name: 'Ask the owner' })).toBeInTheDocument()
    expect(await loadPending()).toBeUndefined()
  })

  it('shows the agent refusal (already waiting)', async () => {
    ownerExists()
    agent.fail('POST /pair/request', 409, 'This phone is already waiting for approval')
    const { user } = await renderApp('/', { role: null })
    await user.click(await screen.findByRole('button', { name: 'Ask the owner' }))
    expect(await screen.findByText('This phone is already waiting for approval')).toBeInTheDocument()
  })
})

describe('Revoked phone (401 -> pair again)', () => {
  it('goes back to pairing with the reason when the agent says revoked', async () => {
    await renderApp('/')
    await heading('orv-1')
    agent.revoke('owner-device')
    ownerExists()
    // The next signed call gets 401 revoked.
    agent.emit('system', { kind: 'x' })
    window.dispatchEvent(new Event('focus'))
    await vi.waitFor(async () => {
      await (await import('@/api/endpoints')).agent.stats().catch(() => null)
      expect(await loadSession()).toBeUndefined()
    })
    expect(await screen.findByText('This phone was removed from the server. Pair it again.')).toBeInTheDocument()
  })
})

describe('defaultName', () => {
  it('names the device after the browser platform', () => {
    expect(defaultName('Mozilla/5.0 (Linux; Android 14; Pixel 8)')).toBe('Android phone')
    expect(defaultName('Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)')).toBe('iPhone')
    expect(defaultName('Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X)')).toBe('iPad')
    expect(defaultName('Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)')).toBe('Mac')
    expect(defaultName('Mozilla/5.0 (Windows NT 10.0; Win64; x64)')).toBe('Windows PC')
    expect(defaultName('curl')).toBe('Browser')
  })
})
