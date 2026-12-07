import { type FormEvent, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ApiError } from '@/api';
import { CopyField } from '@/components/CopyField';
import { SecretInput } from '@/components/SecretInput';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import {
    Card,
    CardContent,
    CardDescription,
    CardFooter,
    CardHeader,
    CardTitle,
} from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Progress } from '@/components/ui/progress';
import { EnvelopeError, type Key, parseKey } from '@/crypto/envelope';
import { formatBytes } from '@/lib/format';
import {
    downloadSecretFile,
    type Revealed,
    type RevealedFile,
    revealSecret,
    UndecryptableError,
} from '@/secrets';

function keyFromFragment(): Key | null | 'bad' {
    const frag = location.hash.slice(1);
    if (frag === '') return null;
    try {
        return parseKey(frag);
    } catch {
        return 'bad';
    }
}

/**
 * Shows a reveal form and contacts the server only when the recipient clicks
 * Reveal (R7), so link previews don't consume one-time secrets.
 */
export function Reveal({ id }: { id: string }) {
    const { t } = useTranslation();
    const [fragmentKey] = useState(keyFromFragment);
    const split = fragmentKey === null;
    const [keyText, setKeyText] = useState('');
    const [needPassword, setNeedPassword] = useState(
        fragmentKey !== null && fragmentKey !== 'bad' && fragmentKey.password,
    );
    const [password, setPassword] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const [gone, setGone] = useState<'' | 'gone' | 'undecryptable'>('');
    const [revealed, setRevealed] = useState<Revealed | null>(null);

    if (fragmentKey === 'bad')
        return <Message title={t('reveal.goneTitle')} body={t('reveal.badLink')} />;
    if (gone) {
        return (
            <Message
                title={t('reveal.goneTitle')}
                body={t(gone === 'gone' ? 'reveal.gone' : 'reveal.undecryptable')}
            />
        );
    }
    if (revealed) {
        if (revealed.kind === 'file') return <FileCard file={revealed} />;
        return (
            <Card>
                <CardHeader>
                    <CardTitle>{t('reveal.revealedTitle')}</CardTitle>
                    {revealed.oneTime && (
                        <CardDescription>{t('reveal.revealedOneTime')}</CardDescription>
                    )}
                </CardHeader>
                <CardContent>
                    <CopyField label={t('reveal.revealedTitle')} value={revealed.text} multiline />
                </CardContent>
            </Card>
        );
    }

    const submit = async (e: FormEvent) => {
        e.preventDefault();
        if (busy) return;
        setError('');
        let key: Key;
        try {
            key = fragmentKey ?? parseKey(keyText.trim());
        } catch {
            return setError(t('reveal.badKey'));
        }
        if (key.password && password === '') {
            if (needPassword) setError(t('reveal.passwordRequired'));
            setNeedPassword(true);
            return;
        }
        setBusy(true);
        try {
            const result = await revealSecret(id, key, key.password ? password : '');
            history.replaceState(null, '', location.pathname); // drop the key from the address bar
            setRevealed(result);
        } catch (err) {
            if (err instanceof ApiError && err.code === 'not_found') return setGone('gone');
            if (err instanceof UndecryptableError) return setGone('undecryptable');
            if (err instanceof ApiError && err.code === 'wrong_key' && !split)
                return setError(t('reveal.linkKeyWrong'));
            if (
                err instanceof ApiError &&
                ['wrong_password', 'wrong_key', 'network'].includes(err.code)
            ) {
                return setError(
                    t(`errors.${err.code as 'wrong_password' | 'wrong_key' | 'network'}`),
                );
            }
            setError(t('errors.generic'));
        } finally {
            setBusy(false);
        }
    };

    return (
        <form onSubmit={submit} noValidate>
            <fieldset disabled={busy} className="contents">
                <Card>
                    <CardHeader>
                        <CardTitle>{t('reveal.title')}</CardTitle>
                        <CardDescription>{t('reveal.description')}</CardDescription>
                    </CardHeader>
                    <CardContent className="grid gap-8">
                        {split && (
                            <div className="grid gap-3">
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
                            <div className="grid gap-3">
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
                    <CardFooter className="justify-end">
                        <Button type="submit" disabled={busy}>
                            {busy ? t('reveal.working') : t('reveal.reveal')}
                        </Button>
                    </CardFooter>
                </Card>
            </fieldset>
        </form>
    );
}

export function Message({ title, body }: { title: string; body: string }) {
    return (
        <Alert>
            <AlertTitle>{title}</AlertTitle>
            <AlertDescription>{body}</AlertDescription>
        </Alert>
    );
}

/**
 * Shows a revealed file's details; nothing is previewed. Save downloads and
 * decrypts it in the file worker. description replaces the default hint.
 */
export function FileCard({ file, description }: { file: RevealedFile; description?: string }) {
    const { t, i18n } = useTranslation();
    const [progress, setProgress] = useState<number | null>(null);
    const [url, setUrl] = useState('');
    const [error, setError] = useState('');

    useEffect(() => () => URL.revokeObjectURL(url), [url]);

    const saveAs = (href: string) => {
        const a = document.createElement('a');
        a.href = href;
        a.download = file.name;
        a.click();
    };

    const save = async () => {
        if (url) return saveAs(url);
        setError('');
        setProgress(0);
        try {
            const blob = await downloadSecretFile(file, setProgress);
            const href = URL.createObjectURL(blob);
            setUrl(href);
            saveAs(href);
        } catch (err) {
            if (err instanceof EnvelopeError) setError(t('reveal.fileDamaged'));
            else if (err instanceof ApiError && err.code === 'not_found')
                setError(t('reveal.fileGone'));
            else if (err instanceof ApiError && err.code === 'network')
                setError(t('errors.network'));
            else setError(t('errors.generic'));
        } finally {
            setProgress(null);
        }
    };

    return (
        <Card>
            <CardHeader>
                <CardTitle>{t('reveal.fileTitle')}</CardTitle>
                <CardDescription>
                    {description ??
                        (file.oneTime ? t('reveal.fileOneTime') : t('reveal.fileReusable'))}
                </CardDescription>
            </CardHeader>
            <CardContent className="grid gap-6">
                <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
                    <dt className="text-muted-foreground">{t('reveal.fileName')}</dt>
                    <dd className="break-all" data-testid="revealed-file-name">
                        {file.name}
                    </dd>
                    <dt className="text-muted-foreground">{t('reveal.fileSize')}</dt>
                    <dd>{formatBytes(file.size, i18n.language)}</dd>
                    <dt className="text-muted-foreground">{t('reveal.fileType')}</dt>
                    <dd className="break-all">{file.type || t('reveal.fileTypeUnknown')}</dd>
                </dl>
                {file.note !== undefined && (
                    <CopyField label={t('reveal.note')} value={file.note} multiline />
                )}
                {progress !== null && (
                    <div className="grid gap-3">
                        <Progress
                            value={progress * 100}
                            aria-label={t('reveal.downloadProgress')}
                        />
                        <p className="text-sm text-muted-foreground">
                            {t('reveal.downloading', { percent: Math.floor(progress * 100) })}
                        </p>
                    </div>
                )}
                {error && (
                    <Alert variant="destructive">
                        <AlertDescription>{error}</AlertDescription>
                    </Alert>
                )}
            </CardContent>
            <CardFooter>
                <Button onClick={save} disabled={progress !== null}>
                    {t('reveal.save')}
                </Button>
            </CardFooter>
        </Card>
    );
}
