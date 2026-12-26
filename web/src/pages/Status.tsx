import { Fragment, useCallback, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ApiError, burnSecret, secretStatus } from '@/api';
import { ErrorAlert, LoadError } from '@/components/LoadError';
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
import { errorKey } from '@/lib/errors';
import { useKeepFocus } from '@/lib/useKeepFocus';
import { burnUncertain, useStatusRead } from '@/lib/useStatusRead';

const maxFailedAttempts = 10; // store.MaxFailedAttempts

/**
 * The creator's private view of a secret. The token stays in the fragment so
 * the page can be bookmarked; it is sent to the server only in a header.
 * Status is fetched on load, when the tab becomes visible, and on Refresh.
 */
export function Status({ id }: { id: string }) {
    const { t, i18n } = useTranslation();
    const [token] = useState(() => location.hash.slice(1));
    const read = useCallback(() => secretStatus(id, token), [id, token]);
    // The status is outdated from a burn, unless refused, until it has been read again.
    const {
        data: status,
        error: readError,
        outdated,
        load,
    } = useStatusRead(token === '' ? null : read);
    const [actionError, setActionError] = useState('');
    const [burnError, setBurnError] = useState(''); // of a burn that may have been done
    const [burnAccepted, setBurnAccepted] = useState(false);
    const [busy, setBusy] = useState<'' | 'refresh' | 'burn'>('');
    const [askedToBurn, setAskedToBurn] = useState(false);
    const [cancelled, setCancelled] = useState(false); // gives the focus back to the burn button
    const refreshRef = useRef<HTMLButtonElement>(null);
    useKeepFocus(busy !== '', refreshRef);

    const invalid =
        token === '' || (readError instanceof ApiError && readError.code === 'not_found');
    const burnable = !outdated && (status?.state === 'available' || status?.state === 'pending');
    const unread = burnAccepted ? 'status.burnedRefreshFailed' : 'status.invalidTitle';
    const error =
        actionError ||
        (burnable && burnError) || // the burn was not done after all
        (readError ? t(outdated ? unread : errorKey(readError)) : '');

    const run = async (kind: 'refresh' | 'burn') => {
        setBusy(kind);
        setActionError('');
        setBurnError('');
        try {
            if (kind === 'burn') {
                await burnSecret(id, token);
                setBurnAccepted(true);
                setAskedToBurn(false);
            }
            await load(kind === 'burn');
        } catch (err) {
            if (burnUncertain(err)) {
                // Never sent again by itself: the status tells whether it was done.
                setAskedToBurn(false);
                setBurnError(t(errorKey(err)));
                await load(true);
            } else setActionError(t(errorKey(err)));
        } finally {
            setBusy('');
        }
    };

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

    if (invalid) {
        return (
            <Alert>
                <AlertTitle>{t('status.invalidTitle')}</AlertTitle>
                <AlertDescription>{t('status.invalid')}</AlertDescription>
            </Alert>
        );
    }
    if (!status) {
        if (!error) return <p className="text-muted-foreground">{t('common.loading')}</p>;
        return <LoadError message={error} onRefresh={load} />;
    }

    const fmt = new Intl.DateTimeFormat(i18n.language, { dateStyle: 'medium', timeStyle: 'short' });
    const state =
        status.state === 'available'
            ? t(
                  status.one_time
                      ? 'status.state_available_oneTime'
                      : 'status.state_available_reusable',
              )
            : t(`status.state_${status.state}`);
    const confirming = askedToBurn && burnable;
    const rows: [string, string][] = [
        [t('status.kind'), t(status.one_time ? 'status.kind_oneTime' : 'status.kind_reusable')],
        [t('status.created'), fmt.format(new Date(status.created_at))],
        [t('status.expires'), fmt.format(new Date(status.expires_at))],
    ];
    // Like the state, activity is not shown while outdated.
    if (!outdated) {
        rows.push([
            t('status.firstOpened'),
            status.opened_at ? fmt.format(new Date(status.opened_at)) : t('status.notYet'),
        ]);
    }
    if (!outdated && !status.one_time)
        rows.push([t('status.openCount'), String(status.open_count)]);
    if (!outdated && status.failed_attempts > 0) {
        rows.push([
            t('status.failedAttempts'),
            t('status.failedAttemptsValue', {
                count: status.failed_attempts,
                max: maxFailedAttempts,
            }),
        ]);
    }

    return (
        <Card>
            <CardHeader>
                <CardTitle>{t('status.title')}</CardTitle>
                <CardDescription>{t('status.description')}</CardDescription>
            </CardHeader>
            <CardContent className="grid gap-6">
                {!outdated && (
                    <div>
                        <p className="text-sm text-muted-foreground">{t('status.state')}</p>
                        <p className="text-lg font-medium">{state}</p>
                        {status.burn_reason && (
                            <p className="text-sm text-muted-foreground">
                                {t(
                                    status.burn_reason === 'creator'
                                        ? 'status.burnedByCreator'
                                        : 'status.burnedByAttempts',
                                )}
                            </p>
                        )}
                    </div>
                )}
                <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-3 text-sm">
                    {rows.map(([label, value]) => (
                        <div key={label} className="contents">
                            <dt className="text-muted-foreground">{label}</dt>
                            <dd>{value}</dd>
                        </div>
                    ))}
                </dl>
                {error && <ErrorAlert message={error} />}
                {confirming && (
                    <Alert variant="destructive">
                        <AlertDescription>{t('status.burnConfirm')}</AlertDescription>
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
                        {refreshButton}
                        {burnable && (
                            <Button
                                variant="destructive"
                                autoFocus={cancelled}
                                disabled={busy !== ''}
                                onClick={() => setAskedToBurn(true)}
                            >
                                {t('status.burn')}
                            </Button>
                        )}
                    </Fragment>
                )}
            </CardFooter>
        </Card>
    );
}
