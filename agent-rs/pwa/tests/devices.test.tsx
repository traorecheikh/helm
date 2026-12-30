import { screen, waitFor, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { agent, now } from '@/mocks/agent'
import { heading, renderApp } from './helpers'

function addDevice(deviceId: string, name: string, role: 'owner' | 'member', addedAt = now() + 1) {
  agent.devices.set(deviceId, { deviceId, name, role, pubkey: deviceId, revoked: false, addedAt, lastSeenAt: now() })
}

async function openPhone(user: Awaited<ReturnType<typeof renderApp>>['user'], name: string) {
  await user.click(await screen.findByRole('button', { name: new RegExp(name) }))
  return screen.findByRole('dialog', { name })
}

describe('Phones', () => {
  it('renames a phone', async () => {
    const { user } = await renderApp('/settings/devices')
    addDevice('m1', 'Tablet', 'member')
    await heading('Phones')
    const sheet = await openPhone(user, 'Tablet')
    const field = within(sheet).getByLabelText('Name of this phone')
    await user.clear(field)
    await user.type(field, 'Pocket')
    await user.click(within(sheet).getByRole('button', { name: 'Save name' }))
    await waitFor(() => expect(agent.devices.get('m1')?.name).toBe('Pocket'))
  })

  it('gives owner rights after a confirmation', async () => {
    const { user } = await renderApp('/settings/devices')
    addDevice('m1', 'Tablet', 'member')
    await heading('Phones')
    const sheet = await openPhone(user, 'Tablet')
    await user.click(within(sheet).getByRole('button', { name: 'Make owner' }))
    const confirm = await screen.findByRole('alertdialog')
    expect(agent.devices.get('m1')?.role).toBe('member')
    await user.click(within(confirm).getByRole('button', { name: 'Make owner' }))
    await waitFor(() => expect(agent.devices.get('m1')?.role).toBe('owner'))
  })

  it('offers neither removal nor rights on the first owner', async () => {
    addDevice('first', 'Laptop', 'owner', 0)
    const { user } = await renderApp('/settings/devices')
    await heading('Phones')
    const sheet = await openPhone(user, 'Laptop')
    expect(within(sheet).queryByRole('button', { name: 'Remove owner rights' })).toBeNull()
    await user.keyboard('{Escape}')
    expect(screen.queryAllByRole('button', { name: 'Remove' })).toHaveLength(0)
  })

  it('a promoted phone gets the owner tools without pairing again', async () => {
    await renderApp('/settings', { role: 'member' })
    Object.assign(agent.devices.get('member-device') ?? {}, { role: 'owner' })
    await heading('Settings')
    expect(await screen.findByRole('button', { name: /Phones/ })).toBeInTheDocument()
  })
})
