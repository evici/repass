import { useCallback, useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ApiError, burnSecret, type SecretStatus, secretStatus } from '@/api';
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

const maxFailedAttempts = 10; // store.MaxFailedAttempts

/**
 * The creator's private view of a secret. The token stays in the fragment so
 * the page can be bookmarked; it is sent to the server only in a header.
 * Status is fetched on load, when the tab becomes visible, and on Refresh.
 */
export function Status({ id }: { id: string }) {
    const { t, i18n } = useTranslation();
    const [token] = useState(() => location.hash.slice(1));
    const [status, setStatus] = useState<SecretStatus | null>(null);
    const [invalid, setInvalid] = useState(token === '');
    const [error, setError] = useState('');
    const [busy, setBusy] = useState<'' | 'refresh' | 'burn'>('');
    const [confirming, setConfirming] = useState(false);
    const latest = useRef(0); // only the most recent read may update the page

    const fail = useCallback(
        (err: unknown) => {
            if (err instanceof ApiError && err.code === 'not_found') return setInvalid(true);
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
        const seq = ++latest.current;
        try {
            const st = await secretStatus(id, token);
            if (seq !== latest.current) return false;
            setStatus(st);
            setError('');
            return true;
        } catch (err) {
            if (seq === latest.current) fail(err);
            return false;
        }
    }, [id, token, fail]);

    useEffect(() => {
        if (token === '') return;
        load();
        const onVisible = () => document.visibilityState === 'visible' && load();
        document.addEventListener('visibilitychange', onVisible);
        return () => document.removeEventListener('visibilitychange', onVisible);
    }, [token, load]);

    const run = async (kind: 'refresh' | 'burn') => {
        setBusy(kind);
        try {
            if (kind === 'burn') {
                await burnSecret(id, token);
                setConfirming(false);
                // The burn went through; say so if the page couldn't confirm the new state.
                if (!(await load())) setError(t('status.burnedRefreshFailed'));
            } else {
                await load();
            }
        } catch (err) {
            fail(err);
        } finally {
            setBusy('');
        }
    };

    const refreshButton = (
        <Button variant="outline" disabled={busy !== ''} onClick={() => run('refresh')}>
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
        return (
            <div className="grid justify-items-start gap-6">
                <ErrorAlert message={error} />
                {refreshButton}
            </div>
        );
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
    const burnable = status.state === 'available' || status.state === 'pending';
    const rows: [string, string][] = [
        [t('status.kind'), t(status.one_time ? 'status.kind_oneTime' : 'status.kind_reusable')],
        [t('status.created'), fmt.format(new Date(status.created_at))],
        [t('status.expires'), fmt.format(new Date(status.expires_at))],
        [
            t('status.firstOpened'),
            status.opened_at ? fmt.format(new Date(status.opened_at)) : t('status.notYet'),
        ],
    ];
    if (!status.one_time) rows.push([t('status.openCount'), String(status.open_count)]);
    if (status.failed_attempts > 0) {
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
                        {refreshButton}
                        {burnable && (
                            <Button
                                variant="destructive"
                                disabled={busy !== ''}
                                onClick={() => setConfirming(true)}
                            >
                                {t('status.burn')}
                            </Button>
                        )}
                    </>
                )}
            </CardFooter>
        </Card>
    );
}

function ErrorAlert({ message }: { message: string }) {
    return (
        <Alert variant="destructive">
            <AlertDescription>{message}</AlertDescription>
        </Alert>
    );
}
