import { type FormEvent, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ApiError, type Config, getConfig } from '@/api';
import { LoginRequired } from '@/auth/LoginRequired';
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
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { MenuSelect } from '@/components/MenuSelect';
import { Switch } from '@/components/ui/switch';
import { type CreatedRequest, createRequest, inboxURL, respondURL } from '@/requests';

const DEFAULT_EXPIRY = 86400;
const MAX_LABEL = 200; // characters; a label names what is asked for

/** Creates a secret request and shows its two links. */
export function RequestNew() {
    const { t } = useTranslation();
    const [config, setConfig] = useState<Config | null>(null);
    const [loadFailed, setLoadFailed] = useState(false);
    const [label, setLabel] = useState('');
    const [expiry, setExpiry] = useState(String(DEFAULT_EXPIRY));
    const [notify, setNotify] = useState(false);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const [created, setCreated] = useState<CreatedRequest | null>(null);

    useEffect(() => {
        getConfig().then(setConfig, () => setLoadFailed(true));
    }, []);

    if (created) {
        return (
            <Card>
                <CardHeader>
                    <CardTitle>{t('requestNew.createdTitle')}</CardTitle>
                    <CardDescription>{t('requestNew.createdDescription')}</CardDescription>
                </CardHeader>
                <CardContent className="grid gap-6">
                    <CopyField label={t('requestNew.respondLink')} value={respondURL(created)} />
                    <CopyField label={t('requestNew.inboxLink')} value={inboxURL(created)} />
                    <Alert variant="destructive">
                        <AlertTitle>{t('requestNew.keepInboxTitle')}</AlertTitle>
                        <AlertDescription>{t('requestNew.keepInbox')}</AlertDescription>
                    </Alert>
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
    if (loadFailed) {
        return (
            <Alert variant="destructive">
                <AlertDescription>{t('errors.network')}</AlertDescription>
            </Alert>
        );
    }
    if (!config) return <p className="text-center text-muted-foreground">{t('common.loading')}</p>;
    if (config.auth.required && !config.auth.user) return <LoginRequired auth={config.auth} />;

    const submit = async (e: FormEvent) => {
        e.preventDefault();
        if (busy) return;
        setError('');
        setBusy(true);
        try {
            setCreated(
                await createRequest({
                    label: label.trim(),
                    expiresIn: Number(expiry),
                    notify: notify && config.auth.notify,
                }),
            );
        } catch (err) {
            const known =
                err instanceof ApiError && (err.code === 'network' || err.code === 'auth_required');
            setError(
                t(known ? `errors.${err.code as 'network' | 'auth_required'}` : 'errors.generic'),
            );
        } finally {
            setBusy(false);
        }
    };

    return (
        <form onSubmit={submit} noValidate>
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
                            />
                            <p className="text-sm text-muted-foreground">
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
                        {config.auth.notify && (
                            <div className="flex items-center gap-3">
                                <Switch id="notify" checked={notify} onCheckedChange={setNotify} />
                                <Label htmlFor="notify">{t('requestNew.notify')}</Label>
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
                            {busy ? t('requestNew.working') : t('requestNew.submit')}
                        </Button>
                    </CardFooter>
                </Card>
            </fieldset>
        </form>
    );
}
