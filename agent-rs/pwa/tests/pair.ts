import { deviceKey, publicKeyB64, saveSession, type Role } from '@/api/identity'
import { agent, now } from '@/mocks/agent'

/** Pairs this test "phone" with the mock agent (its real WebCrypto key) and stores the session, as after pairing. */
export async function pairAs(role: Role = 'owner', name = 'Pixel'): Promise<string> {
  const key = await deviceKey()
  const deviceId = `${role}-device`
  agent.devices.set(deviceId, { deviceId, name, role, pubkey: await publicKeyB64(key), revoked: false, addedAt: now(), lastSeenAt: now() })
  await saveSession({ deviceId, role, name, pairedAt: Date.now() })
  return deviceId
}
