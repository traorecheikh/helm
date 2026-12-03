// Pairing (Android Setup.kt / SetupConnect.kt). The PWA is served by the agent itself, so there is no address step:
// /health says whether the server has an owner. No owner: the pairing code makes this phone the owner (claim).
// An owner: this phone asks to join (request), shows its code, and waits until the owner approves it.
import { DeviceMobile, Key, Rocket } from '@phosphor-icons/react'
import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { agent as api } from '@/api/endpoints'
import { ApiError, toApiError } from '@/api/client'
import { clearPending, deviceKey, fingerprint, loadPending, publicKeyB64, savePending, type Pending } from '@/api/identity'
import type { PlatformId } from '@/api/platform'
import { t } from '@/lib/i18n'
import { useSession } from '@/state/session'
import { Btn, ErrorLine, Field, Loading, Seg } from '@/ui/kit'

type Step = { at: 'checking' } | { at: 'offline'; error: ApiError } | { at: 'code' } | { at: 'request' } | { at: 'wait'; pending: Pending }

/** Android: "Pixel 8", here the browser does not say; a short default the owner recognises. */
export function defaultName(ua = typeof navigator !== 'undefined' ? navigator.userAgent : ''): string {
  if (/iPhone/.test(ua)) return 'iPhone'
  if (/iPad/.test(ua)) return 'iPad'
  if (/Android/.test(ua)) return 'Android phone'
  if (/Mac OS X/.test(ua)) return 'Mac'
  if (/Windows/.test(ua)) return 'Windows PC'
  return 'Browser'
}

function Badge({ children }: { children: ReactNode }) {
  return <div className="flex size-[88px] items-center justify-center rounded-full bg-signal-soft text-signal">{children}</div>
}

function Frame({ children }: { children: ReactNode }) {
  return <main className="mx-auto flex min-h-dvh w-full max-w-md flex-col px-[22px] pt-[max(env(safe-area-inset-top),40px)] pb-10">{children}</main>
}

const POLL_MS = 3000

/** A waiting request survives a reload; otherwise /health says whether the server has an owner. */
async function firstStep(): Promise<Step> {
  try {
    const pending = await loadPending()
    if (pending) return { at: 'wait', pending }
    const health = await api.health()
    return health.claimed ? { at: 'request' } : { at: 'code' }
  } catch (e) {
    return { at: 'offline', error: toApiError(e) }
  }
}

export function Setup() {
  const { paired, reason } = useSession()
  const [step, setStep] = useState<Step>({ at: 'checking' })
  const [code, setCode] = useState('')
  const [name, setName] = useState(defaultName)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(reason === 'revoked' ? t('This phone was removed from the server. Pair it again.') : null)

  useEffect(() => {
    let live = true
    void firstStep().then((next) => {
      if (live) setStep(next)
    })
    return () => {
      live = false
    }
  }, [])
  const check = () => {
    setStep({ at: 'checking' })
    void firstStep().then(setStep)
  }

  async function identity() {
    const key = await deviceKey()
    return { publicKey: await publicKeyB64(key), deviceName: name.trim().slice(0, 60) || defaultName() }
  }

  async function claim() {
    setBusy(true)
    setError(null)
    try {
      const id = await identity()
      const r = await api.claim({ code: code.trim(), ...id })
      await paired({ deviceId: r.deviceId, role: r.role === 'member' ? 'member' : 'owner', name: id.deviceName, pairedAt: Date.now() })
    } catch (e) {
      const err = toApiError(e)
      if (err.status === 409) {
        setStep({ at: 'request' })
        setError(t('This server already has an owner. Ask them to approve this phone.'))
      } else if (err.status === 401) setError(t('That pairing code is not right. Read it again on the server.'))
      else setError(err.offline ? t('The agent did not answer. Check the connection.') : err.message)
    } finally {
      setBusy(false)
    }
  }

  async function request() {
    setBusy(true)
    setError(null)
    try {
      const id = await identity()
      const r = await api.request(id)
      const pending = { requestId: r.requestId, fingerprint: r.fingerprint || (await fingerprint(id.publicKey)), name: id.deviceName }
      await savePending(pending)
      setStep({ at: 'wait', pending })
    } catch (e) {
      const err = toApiError(e)
      if (err.status === 409 && /No owner yet/.test(err.message)) setStep({ at: 'code' })
      setError(err.offline ? t('The agent did not answer. Check the connection.') : err.message)
    } finally {
      setBusy(false)
    }
  }

  const cancelWait = useCallback(async (why: string | null) => {
    await clearPending()
    setError(why)
    setStep({ at: 'request' })
  }, [])

  // Waiting for the owner: poll /pair/status (40 a minute allowed, every 3 s uses 20).
  const waitingFor = step.at === 'wait' ? step.pending : null
  useEffect(() => {
    if (!waitingFor) return
    let live = true
    let timer: ReturnType<typeof setTimeout> | undefined
    const poll = async () => {
      try {
        const s = await api.pairStatus(waitingFor.requestId)
        if (!live) return
        setError(null)
        if (s.status === 'approved' && s.deviceId) {
          await clearPending()
          await paired({ deviceId: s.deviceId, role: 'member', name: waitingFor.name, pairedAt: Date.now() })
          return
        }
        if (s.status === 'denied') return void cancelWait(t('The owner declined this request.'))
        if (s.status === 'expired') return void cancelWait(t('This request expired. Ask again.'))
      } catch (e) {
        if (!live) return
        const err = toApiError(e)
        if (err.status === 404) return void cancelWait(t('This request expired. Ask again.'))
        setError(err.offline ? t('The agent did not answer. Checking again in a moment.') : err.message)
      }
      if (live) timer = setTimeout(() => void poll(), POLL_MS)
    }
    void poll()
    return () => {
      live = false
      clearTimeout(timer)
    }
  }, [waitingFor, cancelWait, paired])

  return (
    <Frame>
      {step.at === 'checking' && (
        <>
          <Badge>
            <Rocket size={40} aria-hidden />
          </Badge>
          <h1 className="mt-5 text-[32px] font-bold tracking-tight">{t('Connect')}</h1>
          <Loading />
        </>
      )}
      {step.at === 'offline' && (
        <>
          <Badge>
            <Rocket size={40} aria-hidden />
          </Badge>
          <h1 className="mt-5 text-[32px] font-bold tracking-tight">{t('Connect')}</h1>
          <ErrorLine error={step.error} />
          <Btn variant="signal" className="mt-6" onClick={check}>
            {t('Try again')}
          </Btn>
        </>
      )}
      {step.at === 'code' && (
        <form
          onSubmit={(e) => {
            e.preventDefault()
            if (code.trim()) void claim()
          }}
        >
          <Badge>
            <Key size={40} aria-hidden />
          </Badge>
          <h1 className="mt-5 text-[32px] font-bold tracking-tight">{t('Pair')}</h1>
          <p className="mt-2 text-[15px] text-muted">{t('This server has no owner yet. Read the pairing code on the server:')}</p>
          <p className="num mt-4 rounded-2xl bg-raise p-3.5 text-sm break-all">ssh root@server cat /etc/helm-agent/pair-code</p>
          <Field label={t('Pairing code')} value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" autoCapitalize="characters" spellCheck={false} maxLength={40} className="num tracking-widest uppercase" />
          <Field label={t('Name of this phone')} value={name} onChange={(e) => setName(e.target.value)} maxLength={60} />
          {error && <ErrorLine error={new Error(error)} />}
          <Btn type="submit" variant="signal" className="mt-6" busy={busy} disabled={!code.trim()}>
            {t('Pair this phone')}
          </Btn>
        </form>
      )}
      {step.at === 'request' && (
        <>
          <Badge>
            <DeviceMobile size={40} aria-hidden />
          </Badge>
          <h1 className="mt-5 text-[32px] font-bold tracking-tight">{t('Pair')}</h1>
          <p className="mt-2 text-[15px] text-muted">{t('This server already has an owner. Ask them to approve this phone from their Helm app.')}</p>
          <Field label={t('Name of this phone')} value={name} onChange={(e) => setName(e.target.value)} maxLength={60} />
          {error && <ErrorLine error={new Error(error)} />}
          <Btn variant="signal" className="mt-6" busy={busy} onClick={() => void request()}>
            {t('Ask the owner')}
          </Btn>
        </>
      )}
      {step.at === 'wait' && (
        <>
          <Badge>
            <DeviceMobile size={40} aria-hidden />
          </Badge>
          <h1 className="mt-5 text-[32px] font-bold tracking-tight">{t('Waiting')}</h1>
          <p className="mt-2 text-[15px] text-muted">{t('The owner sees this code. It must be the same on both phones.')}</p>
          <p aria-label={t('Code {code}', { code: step.pending.fingerprint })} className="num mt-7 text-[44px] leading-none font-medium tracking-wider text-signal">
            {step.pending.fingerprint}
          </p>
          <p className="mt-6 flex items-center gap-2 text-sm text-muted">
            <span className="live-dot inline-block size-2.5 rounded-full bg-ok" aria-hidden />
            {t('This screen updates by itself.')}
          </p>
          {error && <ErrorLine error={new Error(error)} />}
          <Btn className="mt-8" onClick={() => void cancelWait(null)}>
            {t('Cancel')}
          </Btn>
        </>
      )}
    </Frame>
  )
}

/** After pairing: which platform runs the apps (Android: Dokploy, Coolify or none). */
export function PlatformStep() {
  const { setPlatform } = useSession()
  const [choice, setChoice] = useState<PlatformId>('dokploy')
  const [touched, setTouched] = useState(false)
  useEffect(() => {
    let live = true
    api
      .capabilities()
      .then((c) => {
        if (!live || touched) return
        setChoice(c.platform === 'coolify' ? 'coolify' : c.platform === 'dokploy' ? 'dokploy' : c.dokploy ? 'dokploy' : c.coolify ? 'coolify' : 'none')
      })
      .catch(() => {})
    return () => {
      live = false
    }
  }, [touched])
  return (
    <Frame>
      <Badge>
        <Rocket size={40} aria-hidden />
      </Badge>
      <h1 className="mt-5 text-[32px] font-bold tracking-tight">{t('Your apps')}</h1>
      <p className="mt-2 mb-5 text-[15px] text-muted">{t('Where do your apps run? You can change it later in Settings.')}</p>
      <Seg
        label={t('Platform')}
        value={choice}
        onChange={(v) => {
          setTouched(true)
          setChoice(v)
        }}
        options={[
          { value: 'dokploy', label: 'Dokploy' },
          { value: 'coolify', label: 'Coolify' },
          { value: 'none', label: t('None') },
        ]}
      />
      <Btn variant="signal" className="mt-8" onClick={() => setPlatform(choice)}>
        {t('Continue')}
      </Btn>
    </Frame>
  )
}
