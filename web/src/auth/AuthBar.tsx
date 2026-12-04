import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type AuthState, getConfig, logout } from '@/api'

/** Log in / log out, shown when the server has OIDC login. */
export function AuthBar() {
  const { t } = useTranslation()
  const [auth, setAuth] = useState<AuthState | null>(null)

  useEffect(() => {
    getConfig().then(
      (c) => setAuth(c.auth),
      () => {}, // the page shows the load error
    )
  }, [])

  if (!auth?.login) return null
  if (!auth.user) {
    return (
      <a href="/auth/login" className="underline-offset-4 hover:underline">
        {t('auth.login')}
      </a>
    )
  }
  return (
    <span className="flex items-center gap-2 text-muted-foreground">
      {t('auth.signedInAs', { user: auth.user })}
      <button
        type="button"
        className="text-foreground underline-offset-4 hover:underline"
        onClick={() => logout().finally(() => location.reload())}
      >
        {t('auth.logout')}
      </button>
    </span>
  )
}
