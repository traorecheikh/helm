import { p256 } from '@noble/curves/nist.js'
import { http, HttpResponse } from 'msw'
import { describe, expect, it, vi } from 'vitest'
import { api, auth, call, encodePathParam, rawFetch, rawJson, readPrefix, ApiError, qs } from '@/api/client'
import { derToRaw, fromBase64 } from '@/api/der'
import { deviceKey, fingerprint, generateKey, publicKeyB64 } from '@/api/identity'
import { isPublic, message, newNonce, sha256Hex, signedTarget, signHeaders } from '@/api/sign'
import { agent, verify } from '@/mocks/agent'
import { pairAs } from './pair'
import { server } from './server'

const enc = new TextEncoder()

describe('the signed message', () => {
  it('is METHOD, target, time, nonce and the body hash, one per line', () => {
    expect(message('get', '/stats?x=1', '1700000000', 'ab'.repeat(16), 'e3b0')).toBe(`GET\n/stats?x=1\n1700000000\n${'ab'.repeat(16)}\ne3b0`)
  })

  it('hashes the empty body like the agent', async () => {
    expect(await sha256Hex(new Uint8Array())).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')
  })

  it('keeps the raw query string and strips a server prefix', () => {
    expect(signedTarget('http://h/shield/ip/2001:db8::1?x=a%20b&y=1')).toBe('/shield/ip/2001:db8::1?x=a%20b&y=1')
    expect(signedTarget('http://h/helm-api/stats?a=1', '/helm-api/')).toBe('/stats?a=1')
    expect(signedTarget('http://h/other/stats', '/helm-api')).toBe('/other/stats')
    expect(signedTarget('/stats', '', 'http://h')).toBe('/stats')
  })

  it('uses a 32 lowercase hex nonce, new each time', () => {
    const a = newNonce()
    expect(a).toMatch(/^[0-9a-f]{32}$/)
    expect(newNonce()).not.toBe(a)
  })

  it('knows the public routes', () => {
    expect(isPublic('/health')).toBe(true)
    expect(isPublic('/pair/claim')).toBe(true)
    expect(isPublic('/pair/status?requestId=1')).toBe(true)
    expect(isPublic('/notify')).toBe(true)
    expect(isPublic('/healthz')).toBe(false)
    expect(isPublic('/stats')).toBe(false)
  })
})

describe('signHeaders', () => {
  it('produces a DER signature that WebCrypto and noble verify', async () => {
    const key = await generateKey()
    const body = enc.encode('{"ip": "203.0.113.7"}')
    const h = await signHeaders({ deviceId: 'd1', privateKey: key.privateKey }, { method: 'POST', target: '/shield/ban', body, now: 1_700_000_000_000, nonce: '0'.repeat(32) })
    expect(h['X-Helm-Device']).toBe('d1')
    expect(h['X-Helm-Time']).toBe('1700000000')
    expect(h['X-Helm-Nonce']).toBe('0'.repeat(32))
    const der = fromBase64(h['X-Helm-Signature'] ?? '')
    expect(der[0]).toBe(0x30)
    const text = enc.encode(message('POST', '/shield/ban', '1700000000', '0'.repeat(32), await sha256Hex(body)))
    expect(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key.publicKey, derToRaw(der), text)).toBe(true)
    const pub = new Uint8Array(await crypto.subtle.exportKey('raw', key.publicKey))
    expect(p256.verify(der, text, pub, { format: 'der', lowS: false })).toBe(true)
    // A different body does not verify.
    expect(p256.verify(der, enc.encode('tampered'), pub, { format: 'der', lowS: false })).toBe(false)
  })

  it('makes a non-extractable private key and an SPKI public key', async () => {
    const key = await deviceKey()
    expect(key.privateKey.extractable).toBe(false)
    await expect(crypto.subtle.exportKey('pkcs8', key.privateKey)).rejects.toHaveProperty('name')
    const spki = fromBase64(await publicKeyB64(key))
    expect(spki.length).toBe(91)
    expect(spki[0]).toBe(0x30)
    // Same key on the next call (kept in the store).
    expect(await publicKeyB64(await deviceKey())).toBe(await publicKeyB64(key))
  })

  it('computes the agent fingerprint', async () => {
    const fp = await fingerprint(await publicKeyB64(await deviceKey()))
    expect(fp).toMatch(/^[0-9A-F]{5}-[0-9A-F]{5}$/)
  })
})

describe('the signing middleware', () => {
  it('signs typed calls so the agent accepts them', async () => {
    const id = await pairAs('owner')
    const key = await deviceKey()
    auth.signer = { deviceId: id, privateKey: key.privateKey }
    const stats = await call(api.GET('/stats'))
    expect(stats.hostname).toBe('orv-1')
    const state = await call(api.POST('/shield/ban', { body: { ip: '192.0.2.200', duration: '24h' } }))
    expect(state.ip).toBe('192.0.2.200')
    expect(agent.calls).toContain('POST /shield/ban')
  })

  it('signs the query string', async () => {
    const id = await pairAs('owner')
    auth.signer = { deviceId: id, privateKey: (await deviceKey()).privateKey }
    await call(api.GET('/uptime', { params: { query: { days: 60 } } }))
    expect(agent.calls).toContain('GET /uptime?days=60')
  })

  it('keeps an IPv6 address readable in the path', async () => {
    expect(encodePathParam('2001:db8::1')).toBe('2001:db8::1')
    expect(encodePathParam('a b/c')).toBe('a%20b/c')
    const id = await pairAs('owner')
    auth.signer = { deviceId: id, privateKey: (await deviceKey()).privateKey }
    const ip = await call(api.GET('/shield/ip/{ip}', { params: { path: { ip: '2001:db8::1' } } }))
    expect(ip.ip).toBe('2001:db8::1')
  })

  it('never reuses a nonce (each request is signed afresh)', async () => {
    const id = await pairAs('owner')
    auth.signer = { deviceId: id, privateKey: (await deviceKey()).privateKey }
    await Promise.all([call(api.GET('/stats')), call(api.GET('/stats')), call(api.GET('/host'))])
    expect(agent.nonces.size).toBe(3)
  })

  it('sends public routes unsigned and the language on every call', async () => {
    const seen: Headers[] = []
    server.use(
      http.get('*/health', ({ request }) => {
        seen.push(request.headers)
        return HttpResponse.json({ ok: true, version: '3', claimed: false })
      }),
    )
    auth.lang = 'fr'
    auth.signer = { deviceId: 'x', privateKey: (await deviceKey()).privateKey }
    await call(api.GET('/health'))
    auth.lang = 'en'
    expect(seen[0]?.get('X-Helm-Signature')).toBeNull()
    expect(seen[0]?.get('Accept-Language')).toBe('fr')
  })

  it('without a session the agent answers missing signature', async () => {
    await expect(call(api.GET('/stats'))).rejects.toMatchObject({ status: 401, message: 'missing signature' })
  })

  it('a bad key is refused with bad signature', async () => {
    const id = await pairAs('owner')
    auth.signer = { deviceId: id, privateKey: (await generateKey()).privateKey }
    await expect(call(api.GET('/stats'))).rejects.toMatchObject({ status: 401, message: 'bad signature' })
  })

  it('calls onUnpaired when the phone was revoked or is unknown, not for other 401s', async () => {
    const onUnpaired = vi.fn<() => void>()
    auth.onUnpaired = onUnpaired
    const id = await pairAs('owner')
    auth.signer = { deviceId: id, privateKey: (await generateKey()).privateKey }
    await expect(call(api.GET('/stats'))).rejects.toThrow('bad signature')
    expect(onUnpaired).not.toHaveBeenCalled()
    agent.revoke(id)
    await expect(call(api.GET('/stats'))).rejects.toThrow('revoked')
    expect(onUnpaired).toHaveBeenCalledTimes(1)
    auth.signer = { deviceId: 'nobody', privateKey: (await generateKey()).privateKey }
    await expect(call(api.GET('/stats'))).rejects.toThrow('unknown device')
    expect(onUnpaired).toHaveBeenCalledTimes(2)
  })

  it('ignores a late 401 for a request signed by an earlier pairing', async () => {
    const onUnpaired = vi.fn<() => void>()
    auth.onUnpaired = onUnpaired
    const key = (await generateKey()).privateKey
    auth.signer = { deviceId: 'old-device', privateKey: key }
    // The phone pairs again while the request is in flight; the answer then says the old device is unknown.
    server.use(
      http.get('*/stats', () => {
        auth.signer = { deviceId: 'new-device', privateKey: key }
        return HttpResponse.json({ error: 'unknown device' }, { status: 401 })
      }),
    )
    await expect(call(api.GET('/stats'))).rejects.toThrow('unknown device')
    auth.signer = { deviceId: 'old-device', privateKey: key }
    await expect(rawJson('GET', '/stats')).rejects.toThrow('unknown device')
    expect(onUnpaired).not.toHaveBeenCalled()
    // The same answer to a request of the current pairing does unpair.
    await expect(rawJson('GET', '/stats')).rejects.toThrow('unknown device')
    expect(onUnpaired).toHaveBeenCalledTimes(1)
  })
})

describe('call and rawJson', () => {
  it('turns an agent error into ApiError with its message', async () => {
    server.use(http.get('*/stats', () => HttpResponse.json({ error: 'Too many requests, slow down' }, { status: 429 })))
    const e = await call(api.GET('/stats')).catch((x: unknown) => x)
    expect(e).toBeInstanceOf(ApiError)
    expect(e).toMatchObject({ status: 429, message: 'Too many requests, slow down' })
  })

  it('an empty 503 is "Busy, try again"; other empty errors give the status', async () => {
    server.use(http.get('*/stats', () => new HttpResponse(null, { status: 503 })))
    await expect(call(api.GET('/stats'))).rejects.toMatchObject({ status: 503, message: 'Busy, try again' })
    server.use(http.get('*/host', () => new HttpResponse('oops', { status: 502 })))
    await expect(rawJson('GET', '/host')).rejects.toMatchObject({ status: 502, message: 'HTTP 502' })
  })

  it('a network failure is status 0 (offline)', async () => {
    server.use(http.get('*/stats', () => HttpResponse.error()))
    const e = (await call(api.GET('/stats')).catch((x: unknown) => x)) as ApiError
    expect(e.status).toBe(0)
    expect(e.offline).toBe(true)
  })

  it('rawFetch signs the passthrough and rawJson parses its answer', async () => {
    const id = await pairAs('member')
    auth.signer = { deviceId: id, privateKey: (await deviceKey()).privateKey }
    const projects = await rawJson<unknown[]>('GET', '/dokploy/project.all')
    expect(projects).toHaveLength(1)
    const res = await rawFetch('POST', '/dokploy/application.redeploy', { applicationId: 'app-karma' })
    expect(res.ok).toBe(true)
    expect(agent.bodies.get('POST /dokploy/application.redeploy')).toEqual({ applicationId: 'app-karma' })
  })

  it('qs skips empty values', () => {
    expect(qs({ a: 1, b: '', c: undefined, d: 'x y' })).toBe('?a=1&d=x+y')
    expect(qs({})).toBe('')
  })
})

// Behind Traefik or Caddy the agent sits at https://<domain>/helm/: the proxy strips /helm, and the agent's page
// carries <meta name="helm-prefix" content="/helm">. Calls go under the prefix, signed without it (like Android).
describe('behind a proxy that strips /helm', () => {
  /** Stands in for the proxy: records what the browser asked for, strips /helm, then checks the signature the way
   * the agent does on the path it receives. */
  function stripProxy(seen: string[]) {
    return http.all('*/helm/*', async ({ request }) => {
      const u = new URL(request.url)
      seen.push(`${request.method} ${u.pathname}${u.search}`)
      const body = request.method === 'GET' ? undefined : await request.clone().arrayBuffer()
      const stripped = new Request(`${u.origin}${u.pathname.slice('/helm'.length)}${u.search}`, { method: request.method, headers: request.headers, body })
      if (request.headers.get('X-Helm-Signature')) await verify(stripped)
      return HttpResponse.json({ ok: true, version: '3', claimed: true })
    })
  }

  it('reads the prefix from the page, and only a plain path', () => {
    document.head.innerHTML = '<meta name="helm-prefix" content="/helm">'
    expect(readPrefix(document)).toBe('/helm')
    for (const bad of ['', 'helm', '//evil.example', 'https://evil.example/helm', '/helm/../x', '/helm/', '/a b']) {
      document.head.innerHTML = `<meta name="helm-prefix" content="${bad}">`
      expect(readPrefix(document), bad).toBe('')
    }
    document.head.innerHTML = ''
    expect(readPrefix(document)).toBe('')
  })

  it('sends typed, raw and public calls under the prefix, signed without it', async () => {
    const id = await pairAs('owner')
    auth.signer = { deviceId: id, privateKey: (await deviceKey()).privateKey }
    auth.prefix = '/helm'
    const seen: string[] = []
    server.use(stripProxy(seen))
    await call(api.GET('/stats'))
    await call(api.GET('/uptime', { params: { query: { days: 60 } } }))
    await rawJson('GET', '/dokploy/project.all')
    const res = await rawFetch('POST', '/dokploy/application.redeploy', { applicationId: 'app-karma' })
    expect(res.ok).toBe(true)
    await call(api.GET('/health'))
    expect(seen).toEqual([
      'GET /helm/stats',
      'GET /helm/uptime?days=60',
      'GET /helm/dokploy/project.all',
      'POST /helm/dokploy/application.redeploy',
      'GET /helm/health',
    ])
  })
})
