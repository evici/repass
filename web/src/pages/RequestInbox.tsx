import { useCallback, useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ApiError, burnRequest, type RequestStatus, requestStatus } from '@/api';
import { CopyField } from '@/components/CopyField';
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
import { type Bytes, EnvelopeError, fromB64, importPrivateKey } from '@/crypto/envelope';
import { BadAnswerError, BadLinkError, openAnswer, openRequestLabel } from '@/requests';
import { type Revealed, UndecryptableError } from '@/secrets';
import { FileCard } from './Reveal';

/** The inbox fragment is req_priv and the manage token, joined by a dot. */
function parseFragment(): { reqPriv: Bytes; manageToken: string } | null {
    const [priv, manageToken, ...rest] = location.hash.slice(1).split('.');
    try {
        const reqPriv = fromB64(priv);
        return reqPriv.length === 32 && manageToken && rest.length === 0
            ? { reqPriv, manageToken }
            : null;
    } catch {
        return null;
    }
}

/**
 * The requester's private view of a request. Like the status page it reads
 * state on load, when the tab becomes visible, and on Refresh; once answered,
 * it opens and decrypts the answer, which consumes it.
 */
export function RequestInbox({ id }: { id: string }) {
    const { t, i18n } = useTranslation();
    const [link] = useState(parseFragment);
    const [status, setStatus] = useState<RequestStatus | null>(null);
    const [label, setLabel] = useState('');
    const [invalid, setInvalid] = useState(link === null);
    const [error, setError] = useState('');
    const [busy, setBusy] = useState<'' | 'refresh' | 'burn' | 'open'>('');
    const [confirming, setConfirming] = useState(false);
    const [answer, setAnswer] = useState<Revealed | null>(null);
    const latest = useRef(0); // only the most recent read may update the page

    const fail = useCallback(
        (err: unknown) => {
            if (err instanceof ApiError && err.code === 'not_found') return setInvalid(true);
            if (err instanceof BadLinkError || err instanceof EnvelopeError)
                return setInvalid(true); // the link's key doesn't fit
            setError(
                t(
                    err instanceof ApiError && err.code === 'network'
                        ? 'errors.network'
                        : 'errors.generic',
                ),
            );
        },
        [t],
    );

    /** Reads status; a read that a later one has overtaken is dropped. Returns whether it applied. */
    const load = useCallback(async () => {
        if (!link) return false;
        const seq = ++latest.current;
        try {
            const st = await requestStatus(id, link.manageToken);
            const pub = (await importPrivateKey(link.reqPriv)).publicKey;
            const text = st.label ? await openRequestLabel(pub, st.label) : '';
            if (seq !== latest.current) return false;
            setStatus(st);
            setLabel(text);
            setError('');
            return true;
        } catch (err) {
            if (seq === latest.current) fail(err);
            return false;
        }
    }, [id, link, fail]);

    useEffect(() => {
        if (!link) return;
        load();
        const onVisible = () => document.visibilityState === 'visible' && load();
        document.addEventListener('visibilitychange', onVisible);
        return () => document.removeEventListener('visibilitychange', onVisible);
    }, [link, load]);

    const run = async (kind: 'refresh' | 'burn' | 'open') => {
        if (!link || !status) return;
        setBusy(kind);
        setError('');
        try {
            if (kind === 'burn') {
                await burnRequest(id, link.manageToken);
                setConfirming(false);
                if (!(await load())) setError(t('status.burnedRefreshFailed'));
            } else if (kind === 'open') {
                setAnswer(
                    await openAnswer(id, link.reqPriv, link.manageToken, status.eph_pub ?? ''),
                );
                await load();
            } else {
                await load();
            }
        } catch (err) {
            if (err instanceof UndecryptableError) setError(t('inbox.undecryptable'));
            else if (err instanceof BadAnswerError) setError(t('inbox.badAnswer'));
            else if (kind === 'open' && err instanceof ApiError && err.code === 'not_found')
                await load();
            else fail(err);
        } finally {
            setBusy('');
        }
    };

    if (invalid) {
        return (
            <Alert>
                <AlertTitle>{t('inbox.invalidTitle')}</AlertTitle>
                <AlertDescription>{t('inbox.invalid')}</AlertDescription>
            </Alert>
        );
    }

    const refreshButton = (
        <Button variant="outline" disabled={busy !== ''} onClick={() => run('refresh')}>
            {busy === 'refresh' ? t('status.refreshing') : t('status.refresh')}
        </Button>
    );

    if (!status) {
        if (!error) return <p className="text-muted-foreground">{t('common.loading')}</p>;
        return (
            <div className="grid justify-items-start gap-6">
                <ErrorAlert message={error} />
                {refreshButton}
            </div>
        );
    }

    const fmt = new Intl.DateTimeFormat(i18n.language, { dateStyle: 'medium', timeStyle: 'short' });
    const when = (s: string | null) => (s ? fmt.format(new Date(s)) : t('status.notYet'));
    const rows: [string, string][] = [
        [t('status.created'), fmt.format(new Date(status.created_at))],
        [t('status.expires'), fmt.format(new Date(status.expires_at))],
        [t('inbox.answered'), when(status.answered_at)],
        [t('inbox.opened'), when(status.opened_at)],
    ];
    const burnable = status.state === 'open' || status.state === 'answered';

    return (
        <div className="grid gap-8">
            <Card>
                <CardHeader>
                    <CardTitle>{t('inbox.title')}</CardTitle>
                    <CardDescription>{t('inbox.description')}</CardDescription>
                </CardHeader>
                <CardContent className="grid gap-6">
                    {label && (
                        <div>
                            <p className="text-sm text-muted-foreground">{t('inbox.label')}</p>
                            <p className="font-medium break-words">{label}</p>
                        </div>
                    )}
                    <div>
                        <p className="text-sm text-muted-foreground">{t('status.state')}</p>
                        <p className="text-lg font-medium">{t(`inbox.state_${status.state}`)}</p>
                    </div>
                    <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-3 text-sm">
                        {rows.map(([name, value]) => (
                            <div key={name} className="contents">
                                <dt className="text-muted-foreground">{name}</dt>
                                <dd>{value}</dd>
                            </div>
                        ))}
                    </dl>
                    {status.state === 'answered' && !answer && (
                        <p className="text-sm text-muted-foreground">{t('inbox.openHint')}</p>
                    )}
                    {error && <ErrorAlert message={error} />}
                    {confirming && (
                        <Alert variant="destructive">
                            <AlertDescription>{t('inbox.burnConfirm')}</AlertDescription>
                        </Alert>
                    )}
                </CardContent>
                <CardFooter className="flex flex-wrap gap-2">
                    {confirming ? (
                        <>
                            <Button
                                variant="destructive"
                                disabled={busy !== ''}
                                onClick={() => run('burn')}
                            >
                                {busy === 'burn' ? t('status.burning') : t('status.burnYes')}
                            </Button>
                            <Button
                                variant="outline"
                                disabled={busy !== ''}
                                onClick={() => setConfirming(false)}
                            >
                                {t('status.cancel')}
                            </Button>
                        </>
                    ) : (
                        <>
                            {status.state === 'answered' && !answer && (
                                <Button disabled={busy !== ''} onClick={() => run('open')}>
                                    {busy === 'open' ? t('reveal.working') : t('inbox.open')}
                                </Button>
                            )}
                            {refreshButton}
                            {burnable && (
                                <Button
                                    variant="destructive"
                                    disabled={busy !== ''}
                                    onClick={() => setConfirming(true)}
                                >
                                    {t('inbox.burn')}
                                </Button>
                            )}
                        </>
                    )}
                </CardFooter>
            </Card>
            {answer?.kind === 'text' && (
                <Card>
                    <CardHeader>
                        <CardTitle>{t('inbox.answerTitle')}</CardTitle>
                        <CardDescription>{t('inbox.answerConsumed')}</CardDescription>
                    </CardHeader>
                    <CardContent>
                        <CopyField
                            label={t('reveal.revealedTitle')}
                            value={answer.text}
                            multiline
                        />
                    </CardContent>
                </Card>
            )}
            {answer?.kind === 'file' && (
                <FileCard file={answer} description={t('inbox.fileConsumed')} />
            )}
        </div>
    );
}

function ErrorAlert({ message }: { message: string }) {
    return (
        <Alert variant="destructive">
            <AlertDescription>{message}</AlertDescription>
        </Alert>
    );
}
