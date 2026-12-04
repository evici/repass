import { useSyncExternalStore } from 'react'
import { useTranslation } from 'react-i18next'
import { MoonIcon, SunIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { isDark, subscribeTheme, toggleTheme } from '@/lib/theme'

export function ThemeToggle() {
  const { t } = useTranslation()
  const dark = useSyncExternalStore(subscribeTheme, isDark)
  return (
    <Button variant="ghost" size="icon" onClick={toggleTheme} aria-label={t(dark ? 'theme.light' : 'theme.dark')}>
      {dark ? <SunIcon /> : <MoonIcon />}
    </Button>
  )
}
