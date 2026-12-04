import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { AuthBar } from '@/auth/AuthBar'

export function Layout({ children }: { children: ReactNode }) {
  const { t } = useTranslation()
  return (
    <div className="flex min-h-svh flex-col items-center bg-background px-4 py-8 text-foreground sm:py-16">
      <header className="mb-8 text-center">
        <a href="/" className="text-2xl font-semibold tracking-tight">
          {t('app.name')}
        </a>
        <p className="mt-1 text-sm text-muted-foreground">{t('app.tagline')}</p>
        <nav className="mt-3 flex justify-center gap-4 text-sm">
          <a href="/" className="underline-offset-4 hover:underline">
            {t('nav.share')}
          </a>
          <a href="/r/new" className="underline-offset-4 hover:underline">
            {t('nav.request')}
          </a>
          <AuthBar />
        </nav>
      </header>
      <main className="w-full max-w-xl">{children}</main>
    </div>
  )
}
