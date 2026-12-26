import { Fragment, useCallback, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ApiError, burnRequest, requestStatus } from '@/api';
import { CopyField } from '@/components/CopyField';
import { ErrorAlert, LoadError } from '@/components/LoadError';
import { ResultTitle } from '@/components/ResultTitle';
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
import { errorKey } from '@/lib/errors';
import { useKeepFocus } from '@/lib/useKeepFocus';
import { burnUncertain, useStatusRead } from '@/lib/useStatusRead';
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
    const read = useCallback(async () => {
        const status = await requestStatus(id, link!.manageToken);
        const pub = (await importPrivateKey(link!.reqPriv)).publicKey;
        return { status, label: status.label ? await openRequestLabel(pub, status.label) : '' };
    }, [id, link]);
    // The status is outdated from a burn, unless refused, until it has been read again.
    const { data, error: readError, outdated, load } = useStatusRead(link && read);
    const { status, label } = data ?? { status: null, label: '' };
    const [actionError, setActionError] = useState('');
    const [burnError, setBurnError] = useState(''); // of a burn that may have been done
    const [burnAccepted, setBurnAccepted] = useState(false);
    const [busy, setBusy] = useState<'' | 'refresh' | 'burn' | 'open'>('');
    const [askedToBurn, setAskedToBurn] = useState(false);
    const [cancelled, setCancelled] = useState(false); // gives the focus back to the burn button
    const refreshRef = useRef<HTMLButtonElement>(null);
    useKeepFocus(busy !== '', refreshRef);
    const [answer, setAnswer] = useState<Revealed | null>(null);

    const invalid =
        !link ||
        (readError instanceof ApiError && readError.code === 'not_found') ||
        readError instanceof BadLinkError || // the link's key doesn't fit
        readError instanceof EnvelopeError;
    const burnable = !outdated && (status?.state === 'open' || status?.state === 'answered');
    const unread = burnAccepted ? 'status.burnedRefreshFailed' : 'status.invalidTitle';
    const error =
        actionError ||
        (burnable && burnError) || // the burn was not done after all
        (readError ? t(outdated ? unread : errorKey(readError)) : '');

    const run = async (kind: 'refresh' | 'burn' | 'open') => {
        if (!link || !status) return;
        setBusy(kind);
        setActionError('');
        setBurnError('');
        try {
            if (kind === 'burn') {
                await burnRequest(id, link.manageToken);
                setBurnAccepted(true);
                setAskedToBurn(false);
            } else if (kind === 'open') {
                setAnswer(
                    await openAnswer(id, link.reqPriv, link.manageToken, status.eph_pub ?? ''),
                );
            }
            await load(kind === 'burn');
        } catch (err) {
            if (kind === 'burn' && burnUncertain(err)) {
                // Never sent again by itself: the status tells whether it was done.
                setAskedToBurn(false);
                setBurnError(t(errorKey(err)));
                await load(true);
                return;
            }
            const code = err instanceof ApiError ? err.code : '';
            // An unusable response to an open may still have consumed the answer.
            const lost =
                err instanceof UndecryptableError ||
                (kind === 'open' && code === 'invalid_response');
            if (lost) setActionError(t('inbox.undecryptable'));
            else if (err instanceof BadAnswerError) setActionError(t('inbox.badAnswer'));
            else if (code !== 'not_found') setActionError(t(errorKey(err)));
            if (lost || code === 'not_found') await load(); // show what became of it
        } finally {
            setBusy('');
        }
    };

    const invalidAlert = (
        <Alert>
            <AlertTitle>{t('inbox.invalidTitle')}</AlertTitle>
            <AlertDescription>{t('inbox.invalid')}</AlertDescription>
        </Alert>
    );

    const refreshButton = (
        <Button
            ref={refreshRef}
            variant="outline"
            disabled={busy !== ''}
            onClick={() => run('refresh')}
        >
            {busy === 'refresh' ? t('status.refreshing') : t('status.refresh')}
        </Button>
    );

    // An opened answer stays on screen below: it can't be fetched again.
    if (invalid && !answer) return invalidAlert;
    if (!status) {
        if (!error) return <p className="text-muted-foreground">{t('common.loading')}</p>;
        return <LoadError message={error} onRefresh={load} />;
    }

    const fmt = new Intl.DateTimeFormat(i18n.language, { dateStyle: 'medium', timeStyle: 'short' });
    const when = (s: string | null) => (s ? fmt.format(new Date(s)) : t('status.notYet'));
    const rows: [string, string][] = [
        [t('status.created'), fmt.format(new Date(status.created_at))],
        [t('status.expires'), fmt.format(new Date(status.expires_at))],
    ];
    // Like the state, activity is not shown while outdated.
    if (!outdated) {
        rows.push(
            [t('inbox.answered'), when(status.answered_at)],
            [t('inbox.opened'), when(status.opened_at)],
        );
    }
    const openable = !outdated && status.state === 'answered' && !answer;
    const confirming = askedToBurn && burnable;

    return (
        <div className="grid gap-8">
            {invalid ? (
                invalidAlert
            ) : (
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
                        {!outdated && (
                            <div>
                                <p className="text-sm text-muted-foreground">{t('status.state')}</p>
                                <p className="text-lg font-medium">
                                    {t(`inbox.state_${status.state}`)}
                                </p>
                            </div>
                        )}
                        <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-3 text-sm">
                            {rows.map(([name, value]) => (
                                <div key={name} className="contents">
                                    <dt className="text-muted-foreground">{name}</dt>
                                    <dd>{value}</dd>
                                </div>
                            ))}
                        </dl>
                        {openable && (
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
                            <Fragment key="confirm">
                                <Button
                                    variant="destructive"
                                    disabled={busy !== ''}
                                    onClick={() => run('burn')}
                                >
                                    {busy === 'burn' ? t('status.burning') : t('status.burnYes')}
                                </Button>
                                <Button
                                    variant="outline"
                                    autoFocus
                                    disabled={busy !== ''}
                                    onClick={() => {
                                        setAskedToBurn(false);
                                        setCancelled(true);
                                    }}
                                >
                                    {t('status.cancel')}
                                </Button>
                            </Fragment>
                        ) : (
                            <Fragment key="actions">
                                {openable && (
                                    <Button disabled={busy !== ''} onClick={() => run('open')}>
                                        {busy === 'open' ? t('reveal.working') : t('inbox.open')}
                                    </Button>
                                )}
                                {refreshButton}
                                {burnable && (
                                    <Button
                                        variant="destructive"
                                        autoFocus={cancelled}
                                        disabled={busy !== ''}
                                        onClick={() => setAskedToBurn(true)}
                                    >
                                        {t('inbox.burn')}
                                    </Button>
                                )}
                            </Fragment>
                        )}
                    </CardFooter>
                </Card>
            )}
            {answer?.kind === 'text' && (
                <Card>
                    <CardHeader>
                        <ResultTitle>{t('inbox.answerTitle')}</ResultTitle>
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
