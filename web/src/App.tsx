import { Layout } from '@/components/Layout'
import { Create } from '@/pages/Create'
import { NotFound } from '@/pages/NotFound'
import { Reveal } from '@/pages/Reveal'

// Paths are few and fixed (SPEC "URLs"), so a router library isn't needed yet.
function route(path: string) {
  if (path === '/') return <Create />
  const secret = /^\/s\/([A-Za-z0-9_-]+)$/.exec(path)
  if (secret) return <Reveal id={secret[1]} />
  return <NotFound />
}

export default function App() {
  return <Layout>{route(location.pathname)}</Layout>
}
