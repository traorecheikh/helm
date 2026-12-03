// WebCrypto signs ECDSA as raw r||s (IEEE P1363); the agent verifies an ASN.1 DER signature (OpenSSL and the Python
// `cryptography` package): SEQUENCE { INTEGER r, INTEGER s }. A raw 64-byte signature is refused by the agent.

const SCALAR = 32

/** One DER INTEGER: minimal big-endian bytes, with a 0x00 prefix when the high bit is set (DER integers are signed). */
function derInteger(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  let start = 0
  while (start < bytes.length - 1 && bytes[start] === 0) start++
  const body = bytes.subarray(start)
  const pad = (body[0] ?? 0) & 0x80 ? 1 : 0
  const out = new Uint8Array(2 + pad + body.length)
  out[0] = 0x02
  out[1] = pad + body.length
  out.set(body, 2 + pad)
  return out
}

/** Raw P-256 r||s (64 bytes) to DER. Lengths stay under 128, so short-form lengths are enough. */
export function rawToDer(raw: Uint8Array): Uint8Array<ArrayBuffer> {
  if (raw.length !== 2 * SCALAR) throw new Error(`Expected a ${2 * SCALAR}-byte signature, got ${raw.length}`)
  const r = derInteger(raw.subarray(0, SCALAR))
  const s = derInteger(raw.subarray(SCALAR))
  const out = new Uint8Array(2 + r.length + s.length)
  out[0] = 0x30
  out[1] = r.length + s.length
  out.set(r, 2)
  out.set(s, 2 + r.length)
  return out
}

function fail(why: string): never {
  throw new Error(`Bad DER signature: ${why}`)
}

/** DER back to raw r||s, strict (used by tests and the mock agent). */
export function derToRaw(der: Uint8Array): Uint8Array<ArrayBuffer> {
  if (der[0] !== 0x30 || der[1] !== der.length - 2) fail('sequence')
  const raw = new Uint8Array(2 * SCALAR)
  let at = 2
  for (const slot of [0, 1]) {
    if (der[at] !== 0x02) fail('integer tag')
    const len = der[at + 1] ?? fail('length')
    let body = der.subarray(at + 2, at + 2 + len)
    if (body.length !== len || len === 0) fail('integer length')
    if (body[0] === 0 && len > 1 && !((body[1] ?? 0) & 0x80)) fail('non-minimal integer')
    if (body[0] === 0 && len > 1) body = body.subarray(1)
    if (body.length > SCALAR) fail('integer too large')
    raw.set(body, slot * SCALAR + SCALAR - body.length)
    at += 2 + len
  }
  if (at !== der.length) fail('trailing bytes')
  return raw
}

export function toBase64(bytes: Uint8Array): string {
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return btoa(s)
}

export function fromBase64(text: string): Uint8Array<ArrayBuffer> {
  const s = atob(text)
  const out = new Uint8Array(s.length)
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i)
  return out
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}
