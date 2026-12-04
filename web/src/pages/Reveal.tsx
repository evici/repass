import { type FormEvent, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ApiError } from '@/api'
import { CopyField } from '@/components/CopyField'
import { SecretInput } from '@/components/SecretInput'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { type Key, parseKey } from '@/crypto/envelope'
import { type Revealed, revealSecret, UndecryptableError } from '@/secrets'

function keyFromFragment(): Key | null | 'bad' {
  const frag = location.hash.slice(1)
  if (frag === '') return null
  try {
    return parseKey(frag)
  } catch {
    return 'bad'
  }
}

/**
 * Shows a reveal form and contacts the server only when the recipient clicks
 * Reveal (R7), so link previews don't consume one-time secrets.
 */
export function Reveal({ id }: { id: string }) {
  const { t } = useTranslation()
  const [fragmentKey] = useState(keyFromFragment)
  const split = fragmentKey === null
  const [keyText, setKeyText] = useState('')
  const [needPassword, setNeedPassword] = useState(fragmentKey !== null && fragmentKey !== 'bad' && fragmentKey.password)
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [gone, setGone] = useState<'' | 'gone' | 'undecryptable'>('')
  const [revealed, setRevealed] = useState<Revealed | null>(null)

  if (fragmentKey === 'bad') return <Message title={t('reveal.goneTitle')} body={t('reveal.badLink')} />
  if (gone) {
    return <Message title={t('reveal.goneTitle')} body={t(gone === 'gone' ? 'reveal.gone' : 'reveal.undecryptable')} />
  }
  if (revealed) {
    if (revealed.kind === 'unsupported') return <Message title={t('reveal.goneTitle')} body={t('reveal.unsupported')} />
    return (
      <Card>
        <CardHeader>
          <CardTitle>{t('reveal.revealedTitle')}</CardTitle>
          {revealed.oneTime && <CardDescription>{t('reveal.revealedOneTime')}</CardDescription>}
        </CardHeader>
        <CardContent>
          <CopyField label={t('reveal.revealedTitle')} value={revealed.text} multiline />
        </CardContent>
      </Card>
    )
  }

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (busy) return
    setError('')
    let key: Key
    try {
      key = fragmentKey ?? parseKey(keyText.trim())
    } catch {
      return setError(t('reveal.badKey'))
    }
    if (key.password && password === '') {
      if (needPassword) setError(t('reveal.passwordRequired'))
      setNeedPassword(true)
      return
    }
    setBusy(true)
    try {
      const result = await revealSecret(id, key, key.password ? password : '')
      history.replaceState(null, '', location.pathname) // drop the key from the address bar
      setRevealed(result)
    } catch (err) {
      if (err instanceof ApiError && err.code === 'not_found') return setGone('gone')
      if (err instanceof UndecryptableError) return setGone('undecryptable')
      if (err instanceof ApiError && err.code === 'wrong_key' && !split) return setError(t('reveal.linkKeyWrong'))
      if (err instanceof ApiError && ['wrong_password', 'wrong_key', 'network'].includes(err.code)) {
        return setError(t(`errors.${err.code as 'wrong_password' | 'wrong_key' | 'network'}`))
      }
      setError(t('errors.generic'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={submit} noValidate>
      <fieldset disabled={busy} className="contents">
        <Card>
          <CardHeader>
            <CardTitle>{t('reveal.title')}</CardTitle>
            <CardDescription>{t('reveal.description')}</CardDescription>
          </CardHeader>
          <CardContent className="grid gap-6">
            {split && (
              <div className="grid gap-2">
                <Label htmlFor="key">{t('reveal.key')}</Label>
                <Input
                  id="key"
                  autoFocus
                  value={keyText}
                  onChange={(e) => setKeyText(e.target.value)}
                  placeholder={t('reveal.keyPlaceholder')}
                  className="font-mono"
                  autoComplete="off"
                  spellCheck={false}
                />
              </div>
            )}
            {needPassword && (
              <div className="grid gap-2">
                <Label htmlFor="password">{t('reveal.password')}</Label>
                <SecretInput
                  id="password"
                  autoFocus
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
              </div>
            )}
            {error && (
              <Alert variant="destructive">
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}
          </CardContent>
          <CardFooter>
            <Button type="submit" disabled={busy}>
              {busy ? t('reveal.working') : t('reveal.reveal')}
            </Button>
          </CardFooter>
        </Card>
      </fieldset>
    </form>
  )
}

function Message({ title, body }: { title: string; body: string }) {
  return (
    <Alert>
      <AlertTitle>{title}</AlertTitle>
      <AlertDescription>{body}</AlertDescription>
    </Alert>
  )
}
