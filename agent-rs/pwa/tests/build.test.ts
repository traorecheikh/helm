// The built CSS must not inline fonts as data: URLs: the CSP (font-src 'self') would refuse them.
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import config from '../vite.config'

describe('build', () => {
  it('never inlines fonts', async () => {
    const resolved = typeof config === 'function' ? await config({ mode: 'production', command: 'build', isSsrBuild: false, isPreview: false }) : config
    const limit = resolved.build?.assetsInlineLimit
    expect(typeof limit).toBe('function')
    if (typeof limit !== 'function') return
    for (const font of ['a/inter-latin-ext.woff2', 'b.woff', 'c.ttf']) expect(limit(font, Buffer.alloc(10))).toBe(false)
    expect(limit('icon.svg', Buffer.alloc(10))).toBeUndefined()
  })

  it('the last build has no data: font', () => {
    const assets = path.resolve(import.meta.dirname, '../dist/assets')
    if (!existsSync(assets)) return
    for (const css of readdirSync(assets).filter((f) => f.endsWith('.css'))) {
      expect(readFileSync(path.join(assets, css), 'utf8')).not.toContain('data:font')
    }
  })
})
