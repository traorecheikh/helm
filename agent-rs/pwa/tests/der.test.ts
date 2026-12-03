import { p256 } from '@noble/curves/nist.js'
import { describe, expect, it } from 'vitest'
import { derToRaw, fromBase64, rawToDer, toBase64, toHex } from '@/api/der'

const hex = (s: string): Uint8Array => Uint8Array.from(s.match(/../g) ?? [], (b) => parseInt(b, 16))
const fill = (n: number, v: number): Uint8Array => new Uint8Array(n).fill(v)
const cat = (...parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let at = 0
  for (const p of parts) {
    out.set(p, at)
    at += p.length
  }
  return out
}

describe('rawToDer (fixed vectors)', () => {
  it('encodes small r and s without padding', () => {
    const raw = cat(fill(31, 0), hex('01'), fill(31, 0), hex('02'))
    expect(toHex(rawToDer(raw))).toBe('3006020101020102')
  })

  it('pads an integer whose high bit is set with 0x00', () => {
    const raw = cat(fill(32, 0x80), fill(32, 0x7f))
    const der = rawToDer(raw)
    expect(toHex(der)).toBe(`3045022100${'80'.repeat(32)}0220${'7f'.repeat(32)}`)
    expect(der.length).toBe(71)
  })

  it('strips leading zero bytes but keeps a sign byte', () => {
    // r = 0x0000ff.., s = 0x00007f..
    const raw = cat(fill(2, 0), fill(30, 0xff), fill(2, 0), fill(30, 0x7f))
    expect(toHex(rawToDer(raw))).toBe(`3041021f00${'ff'.repeat(30)}021e${'7f'.repeat(30)}`)
  })

  it('encodes a zero scalar as a single 0x00 byte', () => {
    const raw = cat(fill(32, 0), fill(31, 0), hex('05'))
    expect(toHex(rawToDer(raw))).toBe('3006020100020105')
  })

  it('matches a known P-256 signature (noble DER output)', () => {
    const r = 'c7f0a4c4fd1cc42ab27bb4c4b9b98ae1f3d8a4f8bcf1e4f38c7e3a1a8f3b9e10'
    const s = '3a1e9a2b7c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7'
    const sig = p256.Signature.fromBytes(hex(r + s), 'compact')
    expect(toHex(rawToDer(hex(r + s)))).toBe(toHex(sig.toBytes('der')))
  })

  it('refuses a signature that is not 64 bytes', () => {
    expect(() => rawToDer(new Uint8Array(63))).toThrow('Expected a 64-byte signature, got 63')
    expect(() => rawToDer(new Uint8Array(65))).toThrow('Expected a 64-byte signature, got 65')
  })
})

describe('derToRaw', () => {
  it('round-trips random scalars', () => {
    for (let i = 0; i < 200; i++) {
      const raw = crypto.getRandomValues(new Uint8Array(64))
      if (i % 3 === 0) raw.fill(0, 0, i % 32)
      expect(toHex(derToRaw(rawToDer(raw)))).toBe(toHex(raw))
    }
  })

  it.each([
    ['not a sequence', '3106020101020102', 'sequence'],
    ['bad sequence length', '3007020101020102', 'sequence'],
    ['bad integer tag', '3006030101020102', 'integer tag'],
    ['empty integer', '30050200020102', 'integer length'],
    ['non-minimal integer', '300702020001020102', 'non-minimal integer'],
    ['trailing bytes', '300802010102010200ff', 'trailing bytes'],
  ])('refuses %s', (_, der, why) => {
    expect(() => derToRaw(hex(der))).toThrow(why)
  })

  it('refuses an integer longer than the curve', () => {
    const der = cat(hex('3026'), hex('0221'), hex('01'), fill(32, 1), hex('020101'))
    expect(() => derToRaw(der)).toThrow('integer too large')
  })
})

describe('base64', () => {
  it('round-trips bytes', () => {
    const bytes = crypto.getRandomValues(new Uint8Array(77))
    expect(toHex(fromBase64(toBase64(bytes)))).toBe(toHex(bytes))
    expect(toBase64(hex('fbff'))).toBe('+/8=')
  })
})
