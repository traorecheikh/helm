import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { ago, count, duration, flag, pct, size } from '@/lib/fmt'
import { FR } from '@/lib/fr'
import { pick, setLang, t } from '@/lib/i18n'

const SRC = join(import.meta.dirname, '..', 'src')

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((f) => {
    const p = join(dir, f)
    if (statSync(p).isDirectory()) return f === 'mocks' ? [] : files(p)
    return /\.tsx?$/.test(f) && !f.endsWith('.d.ts') ? [p] : []
  })
}

/** Every literal passed to t(): single quotes (with \' escapes) or double quotes. */
export function literals(): Set<string> {
  const keys = new Set<string>()
  const re = /\bt\(\s*(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)")/g
  for (const f of files(SRC)) {
    const text = readFileSync(f, 'utf8')
    for (const m of text.matchAll(re)) keys.add((m[1] ?? m[2] ?? '').replace(/\\(.)/g, '$1'))
  }
  return keys
}

describe('French strings', () => {
  afterEach(() => setLang('en'))

  it('every t() string has a French entry', () => {
    const missing = [...literals()].filter((k) => !(k in FR))
    expect(missing).toEqual([])
  })

  it('no French entry is left over', () => {
    const used = literals()
    expect(Object.keys(FR).filter((k) => !used.has(k))).toEqual([])
  })

  it('keeps the placeholders and follows the copy rules', () => {
    for (const [en, fr] of Object.entries(FR)) {
      const holes = (s: string) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort()
      expect(holes(fr), en).toEqual(holes(en))
      expect(fr, en).not.toMatch(/[—!]/)
      expect(en, en).not.toMatch(/[—!]/)
      // A non-breaking space before : ? % in French (design/screens.md 0.7).
      expect(fr, en).not.toMatch(/ [:?%]/)
    }
  })

  it('translates and fills placeholders', () => {
    expect(t('Banned {ip}', { ip: '1.2.3.4' })).toBe('Banned 1.2.3.4')
    setLang('fr')
    expect(t('Settings')).toBe('Réglages')
    expect(t('Banned {ip}', { ip: '1.2.3.4' })).toBe('Banni 1.2.3.4')
    expect(t('not a key')).toBe('not a key')
    expect(t('{missing} stays', {})).toBe('{missing} stays')
  })

  it('picks the bilingual fields of the agent', () => {
    expect(pick('Down', 'Tombé')).toBe('Down')
    setLang('fr')
    expect(pick('Down', 'Tombé')).toBe('Tombé')
    expect(pick('Down', '')).toBe('Down')
    expect(pick(null, undefined)).toBe('')
  })
})

/** The formatters use no-break spaces (U+202F); compare with plain spaces. */
const sp = (s: string): string => s.replace(/[  ]/g, ' ')

describe('formatting', () => {
  afterEach(() => setLang('en'))

  it('formats sizes in both languages', () => {
    expect(sp(size(0))).toBe('0 B')
    expect(sp(size(1536))).toBe('1.5 KB')
    expect(sp(size(5_200_000_000))).toBe('4.8 GB')
    expect(sp(size(null))).toBe('-')
    setLang('fr')
    expect(sp(size(1536))).toBe('1,5 Ko')
  })

  it('formats percents, counts, durations and flags', () => {
    expect(sp(pct(12.345, 1))).toBe('12.3%')
    expect(sp(pct(Number.NaN))).toBe('-')
    expect(sp(duration(30))).toBe('30 s')
    expect(sp(duration(360))).toBe('6 min')
    expect(sp(duration(3 * 3600 + 600))).toBe('3 h 10')
    expect(sp(duration(7200))).toBe('2 h')
    expect(sp(duration(3 * 86400))).toBe('3 d')
    expect(count(12000)).toBe('12,000')
    expect(flag('fr')).toBe('🇫🇷')
    expect(flag('XYZ')).toBe('')
    expect(flag(null)).toBe('')
    setLang('fr')
    expect(sp(pct(12.5, 1))).toBe('12,5 %')
    expect(sp(duration(3 * 86400))).toBe('3 j')
  })

  it('says how long ago', () => {
    const now = 1_000_000_000_000
    expect(sp(ago(now / 1000 - 10, now))).toBe('just now')
    expect(sp(ago(now / 1000 - 600, now))).toBe('10 min ago')
    expect(sp(ago(null, now))).toBe('-')
    setLang('fr')
    expect(sp(ago(now / 1000 - 600, now))).toBe('il y a 10 min')
  })
})
