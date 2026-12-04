import { Layout } from '@/components/Layout'
import { Create } from '@/pages/Create'
import { NotFound } from '@/pages/NotFound'
import { Reveal } from '@/pages/Reveal'
import { Status } from '@/pages/Status'

// Paths are few and fixed (SPEC "URLs"), so a router library isn't needed yet.
function route(path: string) {
  if (path === '/') return <Create />
  const secret = /^\/s\/([A-Za-z0-9_-]+)$/.exec(path)
  if (secret) return <Reveal id={secret[1]} />
  const status = /^\/status\/([A-Za-z0-9_-]+)$/.exec(path)
  if (status) return <Status id={status[1]} />
  return <NotFound />
}

export default function App() {
  return <Layout>{route(location.pathname)}</Layout>
}
