import { type FormEvent, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ApiError } from '@/api';
import { LoginRequired } from '@/auth/LoginRequired';
import { CopyField } from '@/components/CopyField';
import { LinkGroup } from '@/components/LinkGroup';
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
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { MenuSelect } from '@/components/MenuSelect';
import { Switch } from '@/components/ui/switch';
import { AccountChangedError, loadConfig, useConfig, useNotifyChoice } from '@/config';
import { errorKey } from '@/lib/errors';
import { formatTime } from '@/lib/format';
import { useIgnoreHeldEnter } from '@/lib/submitOnCtrlEnter';
import { useKeepFocus } from '@/lib/useKeepFocus';
import { type CreatedRequest, createRequest, inboxURL, respondURL } from '@/requests';

const DEFAULT_EXPIRY = 86400;
const MAX_LABEL = 200; // characters; a label names what is asked for

/** Creates a secret request and shows its two links. */
export function RequestNew() {
    const { t, i18n } = useTranslation();
    const { config, error: configError } = useConfig();
    const [label, setLabel] = useState('');
    const [expiry, setExpiry] = useState(String(DEFAULT_EXPIRY));
    const { offered, notify, setNotify, withNotify } = useNotifyChoice(config?.auth);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const [created, setCreated] = useState<CreatedRequest | null>(null);
    useKeepFocus(busy);
    const onKeyDown = useIgnoreHeldEnter();

    if (created) {
        const { at, approximate } = created.expiry;
        return (
            <Card>
                <CardHeader>
                    <ResultTitle>{t('requestNew.createdTitle')}</ResultTitle>
                    <CardDescription>
                        {t(approximate ? 'requestNew.expiresAround' : 'requestNew.expiresHint', {
                            when: formatTime(at, i18n.language),
                        })}
                    </CardDescription>
                </CardHeader>
                <CardContent className="grid gap-6">
                    <LinkGroup kind="send" title={t('requestNew.sendTitle')}>
                        <CopyField
                            label={t('requestNew.respondLink')}
                            value={respondURL(created)}
                            copyLabel={t('requestNew.copyRespond')}
                            primary
                            hint={t('requestNew.respondHint')}
                        />
                    </LinkGroup>
                    <LinkGroup kind="keep" title={t('created.keepTitle')}>
                        <CopyField
                            label={t('requestNew.inboxLink')}
                            value={inboxURL(created)}
                            copyLabel={t('requestNew.copyInbox')}
                            hint={
                                <Alert variant="destructive">
                                    <AlertTitle>{t('requestNew.keepInboxTitle')}</AlertTitle>
                                    <AlertDescription>{t('requestNew.keepInbox')}</AlertDescription>
                                </Alert>
                            }
                        />
                    </LinkGroup>
                </CardContent>
                <CardFooter>
                    <Button
                        variant="outline"
                        onClick={() => {
                            setCreated(null);
                            setLabel('');
                        }}
                    >
                        {t('requestNew.another')}
                    </Button>
                </CardFooter>
            </Card>
        );
    }
    if (!config) {
        if (configError)
            return <LoadError message={t(errorKey(configError))} onRefresh={loadConfig} />;
        return <p className="text-center text-muted-foreground">{t('common.loading')}</p>;
    }
    // Signing out in another tab must not discard what was already entered here.
    if (config.auth.required && !config.auth.user && label === '')
        return <LoginRequired auth={config.auth} />;

    const submit = async (e: FormEvent) => {
        e.preventDefault();
        if (busy) return;
        setError('');
        setBusy(true);
        try {
            setCreated(
                await withNotify((notify) =>
                    createRequest({
                        label: label.trim(),
                        expiresIn: Number(expiry),
                        notify,
                    }),
                ),
            );
        } catch (err) {
            // The login has ended; the header should say so.
            if (err instanceof ApiError && err.code === 'auth_required') loadConfig();
            setError(
                t(err instanceof AccountChangedError ? 'errors.account_changed' : errorKey(err)),
            );
        } finally {
            setBusy(false);
        }
    };

    return (
        <form onSubmit={submit} onKeyDown={onKeyDown} noValidate>
            <fieldset disabled={busy} className="contents">
                <Card>
                    <CardHeader>
                        <CardTitle>{t('requestNew.title')}</CardTitle>
                        <CardDescription>{t('requestNew.description')}</CardDescription>
                    </CardHeader>
                    <CardContent className="grid gap-8">
                        <div className="grid gap-3">
                            <Label htmlFor="label">{t('requestNew.label')}</Label>
                            <Input
                                id="label"
                                autoFocus
                                maxLength={MAX_LABEL}
                                value={label}
                                onChange={(e) => setLabel(e.target.value)}
                                placeholder={t('requestNew.labelPlaceholder')}
                                autoComplete="off"
                                aria-describedby="label-hint"
                            />
                            <p id="label-hint" className="text-sm text-muted-foreground">
                                {t('requestNew.labelHint')}
                            </p>
                        </div>
                        <div className="grid gap-3">
                            <Label id="expiry-label">{t('create.expiry')}</Label>
                            <MenuSelect
                                labelId="expiry-label"
                                className="w-40"
                                value={expiry}
                                onValueChange={setExpiry}
                                options={config.expiry_presets
                                    .filter((p): p is 3600 | 86400 | 604800 =>
                                        [3600, 86400, 604800].includes(p),
                                    )
                                    .map((p) => ({
                                        value: String(p),
                                        label: t(`create.expiry_${p}`),
                                    }))}
                            />
                        </div>
                        {offered && (
                            <div className="flex items-center gap-3">
                                <Switch id="notify" checked={notify} onCheckedChange={setNotify} />
                                <Label htmlFor="notify">{t('requestNew.notify')}</Label>
                            </div>
                        )}
                        {error && <ErrorAlert message={error} />}
                    </CardContent>
                    <CardFooter className="justify-end">
                        <Button type="submit" disabled={busy}>
                            {busy ? t('requestNew.working') : t('requestNew.submit')}
                        </Button>
                    </CardFooter>
                </Card>
            </fieldset>
        </form>
    );
}
