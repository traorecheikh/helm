// End-to-end journeys in a real Chromium: the built app, a real WebCrypto key in IndexedDB, signed requests checked
// by the mock agent in the MSW service worker. The mock state lives in the page, so a test navigates inside the app
// (history.pushState) instead of reloading, and pairs through the UI first.
import { expect, test, type Page } from '@playwright/test'

const PAIR_CODE = 'K7Q2M9X4PA'

async function openApp(page: Page) {
  await page.goto('./')
  await page.waitForFunction(() => Boolean(window.helmMock))
}

/** In-app navigation: React Router listens to popstate, the mock agent keeps its state. */
async function go(page: Page, path: string) {
  await page.evaluate((to) => {
    window.history.pushState({}, '', `/helm${to}`)
    window.dispatchEvent(new PopStateEvent('popstate'))
  }, path)
}

async function pairAsOwner(page: Page) {
  await openApp(page)
  await expect(page.getByRole('heading', { name: 'Pair' })).toBeVisible()
  await page.getByLabel('Pairing code').fill(PAIR_CODE.toLowerCase())
  await page.getByRole('button', { name: 'Pair this phone' }).click()
  await expect(page.getByRole('heading', { name: 'Your apps' })).toBeVisible()
  await page.getByRole('button', { name: 'Continue' }).click()
  await expect(page.getByRole('heading', { name: 'orv-1' })).toBeVisible()
}

test.describe('pairing', () => {
  test('the first phone claims the server with the pairing code and becomes the owner', async ({ page }) => {
    await openApp(page)
    await page.getByLabel('Pairing code').fill('WRONGCODE1')
    await page.getByRole('button', { name: 'Pair this phone' }).click()
    await expect(page.getByText('That pairing code is not right. Read it again on the server.')).toBeVisible()

    await page.getByLabel('Pairing code').fill(PAIR_CODE)
    await page.getByRole('button', { name: 'Pair this phone' }).click()
    await expect(page.getByRole('heading', { name: 'Your apps' })).toBeVisible()
    await expect(page.getByRole('radio', { name: 'Dokploy' })).toBeChecked()
    await page.getByRole('button', { name: 'Continue' }).click()
    await expect(page.getByRole('heading', { name: 'orv-1' })).toBeVisible()

    // The device key stays in the browser: non-extractable, in IndexedDB.
    const key = await page.evaluate(
      () =>
        new Promise<{ extractable: boolean; curve: string } | null>((resolve, reject) => {
          const open = indexedDB.open('helm')
          open.addEventListener('error', () => reject(open.error))
          open.addEventListener('success', () => {
            const read = open.result.transaction('keys').objectStore('keys').get('device-key')
            read.addEventListener('error', () => reject(read.error))
            read.addEventListener('success', () => {
              const pair = read.result as CryptoKeyPair | undefined
              resolve(pair ? { extractable: pair.privateKey.extractable, curve: (pair.privateKey.algorithm as EcKeyAlgorithm).namedCurve } : null)
            })
          })
        }),
    )
    expect(key).toEqual({ extractable: false, curve: 'P-256' })
    const roles = await page.evaluate(() => [...(window.helmMock?.agent.devices.values() ?? [])].map((d) => d.role))
    expect(roles).toEqual(['owner'])
  })

  test('a second phone asks to join, shows its code and becomes a member once approved', async ({ page }) => {
    await openApp(page)
    // The owner's phone pairs between this phone's health check and its claim: the agent answers 409.
    await expect(page.getByLabel('Pairing code')).toBeVisible()
    await page.evaluate(() => {
      const at = Math.floor(Date.now() / 1000)
      window.helmMock?.agent.devices.set('owner-1', { deviceId: 'owner-1', name: 'Owner', role: 'owner', pubkey: 'x', revoked: false, addedAt: at, lastSeenAt: at })
    })
    await page.getByLabel('Pairing code').fill(PAIR_CODE)
    await page.getByRole('button', { name: 'Pair this phone' }).click()
    await expect(page.getByRole('alert')).toHaveText('This server already has an owner. Ask them to approve this phone.')

    await page.getByRole('button', { name: 'Ask the owner' }).click()
    await expect(page.getByRole('heading', { name: 'Waiting' })).toBeVisible()
    const code = page.getByLabel(/^Code /)
    await expect(code).toHaveText(/^[0-9A-F]{5}-[0-9A-F]{5}$/)

    await page.evaluate(() => window.helmMock?.agent.approve())
    await expect(page.getByRole('heading', { name: 'Your apps' })).toBeVisible({ timeout: 10_000 })
    await page.getByRole('button', { name: 'Continue' }).click()
    await expect(page.getByRole('heading', { name: 'orv-1' })).toBeVisible()
    const roles = await page.evaluate(() => [...(window.helmMock?.agent.devices.values() ?? [])].map((d) => d.role))
    expect(roles).toEqual(['owner', 'member'])
  })
})

test('ban an address for 24 h, then unban it', async ({ page }) => {
  await pairAsOwner(page)
  await page.getByRole('link', { name: 'Shield' }).click()
  await page.getByRole('button', { name: /192\.0\.2\.99/ }).click()
  const sheet = page.getByRole('dialog', { name: '192.0.2.99' })
  await sheet.getByRole('button', { name: 'Ban for 24 h' }).click()
  await expect(page.getByText('Banned 192.0.2.99')).toBeVisible()
  expect(await page.evaluate(() => window.helmMock?.agent.bans.has('192.0.2.99'))).toBe(true)

  await sheet.getByRole('button', { name: 'Unban' }).click()
  await expect(page.getByText('Unbanned 192.0.2.99')).toBeVisible()
  expect(await page.evaluate(() => window.helmMock?.agent.bans.has('192.0.2.99'))).toBe(false)
})

test('lock the server down after a confirmation, then end the lockdown', async ({ page }) => {
  await pairAsOwner(page)
  await go(page, '/shield?tab=rules')
  await page.getByRole('radio', { name: '15 min' }).click()
  await page.getByRole('button', { name: 'Lock down' }).click()
  const confirm = page.getByRole('alertdialog', { name: 'Lock the server down?' })
  await expect(confirm).toContainText('For 15 min')
  await confirm.getByRole('button', { name: 'Lock down' }).click()
  await expect(page.getByText(/Lockdown is on until/).first()).toBeVisible()
  expect(await page.evaluate(() => (window.helmMock?.agent.panicUntil ?? 0) > Date.now() / 1000)).toBe(true)

  await page.getByRole('button', { name: 'End now' }).click()
  await expect(page.getByText('Lockdown ended. Every country can reach the server again.')).toBeVisible()
})

test('run a read-only query on a Postgres database', async ({ page }) => {
  await pairAsOwner(page)
  await go(page, '/apps/postgres/pg-karma?tab=data')
  await expect(page.getByText('16.4')).toBeVisible()
  await page.getByRole('textbox', { name: 'SQL' }).fill('SELECT id, email FROM users')
  await page.getByRole('button', { name: 'Run' }).click()
  await expect(page.getByText('a@example.com')).toBeVisible()
  await expect(page.getByText('2 rows')).toBeVisible()

  await page.getByRole('textbox', { name: 'SQL' }).fill('DELETE FROM users')
  await page.getByRole('button', { name: 'Run' }).click()
  await expect(page.getByRole('alert').first()).toContainText('Only one read-only query')
})

test('follow the live logs of a service and of a deploy', async ({ page }) => {
  await pairAsOwner(page)
  await page.getByRole('link', { name: 'Apps' }).click()
  await page.getByRole('button', { name: /^karma/ }).first().click()
  await expect(page.getByRole('heading', { name: 'karma' })).toBeVisible()
  await page.getByRole('tab', { name: 'Logs' }).click()
  await expect(page.getByText(/karma-web-1 listening on :3000/)).toBeVisible()

  await page.getByRole('tab', { name: 'Deploys' }).click()
  await page.getByRole('button', { name: /Fix login/ }).click()
  await expect(page.getByText('Build done')).toBeVisible()
  await expect(page.getByText('Stream ended')).toBeVisible()
})
