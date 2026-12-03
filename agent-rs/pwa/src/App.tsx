import { QueryClientProvider, type QueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { BrowserRouter, MemoryRouter, Navigate, Route, Routes, useSearchParams } from 'react-router'
import { useLang } from '@/lib/i18n'
import { LiveProvider } from '@/state/live'
import { SessionProvider, useSession } from '@/state/session'
import { ToastProvider } from '@/state/toast'
import { useTheme } from '@/state/theme'
import { Apps } from '@/screens/Apps'
import { Deploy } from '@/screens/Deploy'
import { Home } from '@/screens/Home'
import { Search } from '@/screens/Search'
import { Containers, HostScreen, Server, UptimeScreen } from '@/screens/Server'
import { Service } from '@/screens/Service'
import { Activity, Devices, Settings } from '@/screens/Settings'
import { PlatformStep, Setup } from '@/screens/Setup'
import { Shield } from '@/screens/Shield'
import { Dock } from '@/ui/Dock'
import { Loading } from '@/ui/kit'

/** Old Android deep links (`ip?ip=`, `bans`, ...) mapped to the PWA routes. */
function IpLink() {
  const [params] = useSearchParams()
  return <Navigate replace to={`/shield?tab=live&ip=${encodeURIComponent(params.get('ip') ?? '')}`} />
}

function Paired() {
  const { platform } = useSession()
  const [search, setSearch] = useState(false)
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setSearch(true)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])
  if (!platform) return <PlatformStep />
  return (
    <>
      <Routes>
        <Route path="/" element={<Home />} />
        <Route path="/apps" element={<Apps />} />
        <Route path="/apps/:kind/:id" element={<Service />} />
        <Route path="/deploy/:deploymentId" element={<Deploy />} />
        <Route path="/shield" element={<Shield />} />
        <Route path="/server" element={<Server />} />
        <Route path="/server/uptime" element={<UptimeScreen />} />
        <Route path="/server/containers" element={<Containers />} />
        <Route path="/server/host" element={<HostScreen />} />
        <Route path="/settings" element={<Settings />} />
        <Route path="/settings/devices" element={<Devices />} />
        <Route path="/settings/activity" element={<Activity />} />
        <Route path="/live" element={<Navigate replace to="/shield?tab=live" />} />
        <Route path="/bans" element={<Navigate replace to="/shield?tab=bans" />} />
        <Route path="/map" element={<Navigate replace to="/shield?tab=map" />} />
        <Route path="/ip" element={<IpLink />} />
        <Route path="/pulse" element={<Navigate replace to="/" />} />
        <Route path="/overnight" element={<Navigate replace to="/" />} />
        <Route path="/alerts" element={<Navigate replace to="/?sheet=alerts" />} />
        <Route path="/uptime" element={<Navigate replace to="/server/uptime" />} />
        <Route path="/devices" element={<Navigate replace to="/settings/devices" />} />
        <Route path="*" element={<Navigate replace to="/" />} />
      </Routes>
      <Dock onSearch={() => setSearch(true)} />
      <Search open={search} onOpenChange={setSearch} />
    </>
  )
}

function Gate() {
  const { phase } = useSession()
  if (phase === 'loading') return <Loading />
  if (phase === 'unpaired') return <Setup />
  return (
    <LiveProvider>
      <Paired />
    </LiveProvider>
  )
}

function Themed({ children }: { children: React.ReactNode }) {
  useTheme()
  const lang = useLang()
  // Re-render every screen when the language changes (strings are read at render time).
  return <div key={lang}>{children}</div>
}

export function App({ client, initialPath }: { client: QueryClient; initialPath?: string }) {
  const tree = (
    <QueryClientProvider client={client}>
      <ToastProvider>
        <SessionProvider>
          <Themed>
            <Gate />
          </Themed>
        </SessionProvider>
      </ToastProvider>
    </QueryClientProvider>
  )
  // Tests render at a path with a memory router; the app uses the browser under /helm/.
  return initialPath ? <MemoryRouter initialEntries={[initialPath]}>{tree}</MemoryRouter> : <BrowserRouter basename="/helm">{tree}</BrowserRouter>
}
