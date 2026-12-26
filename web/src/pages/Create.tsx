import { ChevronDownIcon } from 'lucide-react';
import { type FormEvent, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ApiError } from '@/api';
import { LoginRequired } from '@/auth/LoginRequired';
import { ErrorAlert, LoadError } from '@/components/LoadError';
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
import { Textarea } from '@/components/ui/textarea';
import { FileDrop } from '@/components/FileDrop';
import { SecretInput } from '@/components/SecretInput';
import { Progress } from '@/components/ui/progress';
import { AccountChangedError, loadConfig, useConfig, useNotifyChoice } from '@/config';
import { errorKey } from '@/lib/errors';
import { formatBytes } from '@/lib/format';
import { useSubmitOnCtrlEnter } from '@/lib/submitOnCtrlEnter';
import { useFormError } from '@/lib/useFormError';
import { useKeepFocus } from '@/lib/useKeepFocus';
import { type CreatedSecret, createSecret, metaFits } from '@/secrets';
import { Created } from './Created';

const DEFAULT_EXPIRY = 86400;
const UNITS = [60, 3600, 86400] as const;
type Unit = (typeof UNITS)[number];

export function Create() {
    const { t, i18n } = useTranslation();
    const { config, error: configError } = useConfig();
    const [text, setText] = useState('');
    const [file, setFile] = useState<File>();
    const [progress, setProgress] = useState<number | null>(null); // upload fraction while a file is sent
    const [expiry, setExpiry] = useState(String(DEFAULT_EXPIRY));
    const [customAmount, setCustomAmount] = useState('2');
    const [customUnit, setCustomUnit] = useState<Unit>(86400);
    const [oneTime, setOneTime] = useState(true);
    const [password, setPassword] = useState('');
    const [split, setSplit] = useState(false);
    const { offered, notify, setNotify, withNotify } = useNotifyChoice(config?.auth);
    const [busy, setBusy] = useState(false);
    const { error, fail, clear, clearAboutFile, describe } = useFormError();
    const [created, setCreated] = useState<{
        secret: CreatedSecret;
        split: boolean;
        oneTime: boolean;
    } | null>(null);
    useKeepFocus(busy);
    const onKeyDown = useSubmitOnCtrlEnter();

    if (created) {
        return (
            <Created
                {...created}
                onAnother={() => {
                    setCreated(null);
                    setText('');
                    setFile(undefined);
                    setPassword('');
                }}
            />
        );
    }
    if (!config) {
        if (configError)
            return <LoadError message={t(errorKey(configError))} onRefresh={loadConfig} />;
        return <p className="text-center text-muted-foreground">{t('common.loading')}</p>;
    }
    // Signing out in another tab must not discard what was already entered here.
    if (config.auth.required && !config.auth.user && text === '' && !file)
        return <LoginRequired auth={config.auth} />;

    const fmt = (secs: number) =>
        secs % 86400 === 0
            ? t('duration.days', { count: secs / 86400 })
            : secs % 3600 === 0
              ? t('duration.hours', { count: secs / 3600 })
              : t('duration.minutes', { count: Math.round(secs / 60) });

    // Names the choices only, never the password or the email address.
    const activeOptions = [
        password !== '' && t('create.optionPassword'),
        split && t('create.optionSplit'),
        notify && t('create.optionNotify'),
    ].filter(Boolean);

    const submit = async (e: FormEvent) => {
        e.preventDefault();
        if (busy) return;
        clear();
        if (text === '' && !file) return fail(t('create.empty'), 'secret', true);
        if (file && file.size > config.max_file_bytes) {
            return fail(
                t('create.fileTooLarge', {
                    max: formatBytes(config.max_file_bytes, i18n.language),
                }),
                'remove-file',
                true,
            );
        }
        if (!metaFits(text, file, config.max_text_bytes))
            return fail(t(file ? 'create.noteTooLong' : 'create.tooLong'), 'secret', !!file);
        const expiresIn =
            expiry === 'custom' ? Math.round(Number(customAmount) * customUnit) : Number(expiry);
        if (
            expiry === 'custom' &&
            !(expiresIn >= config.min_expiry && expiresIn <= config.max_expiry)
        ) {
            return fail(
                t('create.customRange', {
                    min: fmt(config.min_expiry),
                    max: fmt(config.max_expiry),
                }),
                'custom-amount',
            );
        }
        setBusy(true);
        try {
            const secret = await withNotify((notify) =>
                createSecret({
                    text,
                    file,
                    password,
                    expiresIn,
                    oneTime,
                    notify,
                    onProgress: setProgress,
                }),
            );
            setCreated({ secret, split, oneTime });
        } catch (err) {
            const code = err instanceof ApiError ? err.code : '';
            if (code === 'auth_required') loadConfig(); // the login has ended
            if (err instanceof AccountChangedError) {
                fail(t('errors.account_changed'));
            } else if (file && code === 'not_found') {
                fail(t('create.uploadExpired'), undefined, true);
            } else if (file && code === 'too_large') {
                fail(
                    t('create.fileTooLarge', {
                        max: formatBytes(config.max_file_bytes, i18n.language),
                    }),
                    'remove-file',
                    true,
                );
            } else {
                fail(t(errorKey(err)));
            }
        } finally {
            setBusy(false);
            setProgress(null);
        }
    };

    return (
        <form onSubmit={submit} onKeyDown={onKeyDown} noValidate>
            <fieldset disabled={busy} className="contents">
                <Card>
                    <CardHeader>
                        <CardTitle>{t('create.title')}</CardTitle>
                        <CardDescription>{t('create.description')}</CardDescription>
                    </CardHeader>
                    <CardContent className="grid gap-8">
                        <div className="grid gap-3">
                            <Label htmlFor="secret">
                                {file ? t('create.note') : t('create.secret')}
                            </Label>
                            <Textarea
                                id="secret"
                                autoFocus
                                value={text}
                                onChange={(e) => setText(e.target.value)}
                                placeholder={
                                    file
                                        ? t('create.notePlaceholder')
                                        : t('create.secretPlaceholder')
                                }
                                className="min-h-28 font-mono sm:min-h-36"
                                spellCheck={false}
                                autoComplete="off"
                                {...describe('secret')}
                            />
                            <FileDrop
                                file={file}
                                onChange={(next) => {
                                    clearAboutFile();
                                    setFile(next);
                                }}
                                describedBy="file-hint"
                                errorId={describe('remove-file')['aria-describedby']}
                            />
                            <p id="file-hint" className="text-sm text-muted-foreground">
                                {t('create.fileLimit', {
                                    max: formatBytes(config.max_file_bytes, i18n.language),
                                })}
                            </p>
                        </div>

                        <div className="grid gap-3">
                            <Label id="expiry-label">{t('create.expiry')}</Label>
                            <div className="flex flex-wrap gap-2">
                                <MenuSelect
                                    labelId="expiry-label"
                                    className="w-40"
                                    value={expiry}
                                    onValueChange={setExpiry}
                                    options={[
                                        ...config.expiry_presets
                                            .filter((p): p is 3600 | 86400 | 604800 =>
                                                [3600, 86400, 604800].includes(p),
                                            )
                                            .map((p) => ({
                                                value: String(p),
                                                label: t(`create.expiry_${p}`),
                                            })),
                                        ...(config.allow_custom_expiry
                                            ? [{ value: 'custom', label: t('create.expiryCustom') }]
                                            : []),
                                    ]}
                                />
                                {expiry === 'custom' && (
                                    <>
                                        <Input
                                            id="custom-amount"
                                            {...describe('custom-amount')}
                                            type="number"
                                            min={1}
                                            value={customAmount}
                                            onChange={(e) => setCustomAmount(e.target.value)}
                                            aria-label={t('create.customAmount')}
                                            className="w-24"
                                        />
                                        <MenuSelect
                                            className="w-32"
                                            labelId="expiry-label"
                                            value={String(customUnit)}
                                            onValueChange={(v) => setCustomUnit(Number(v) as Unit)}
                                            options={UNITS.map((u) => ({
                                                value: String(u),
                                                label: t(`create.unit_${u}`),
                                            }))}
                                        />
                                    </>
                                )}
                            </div>
                        </div>

                        <div className="flex items-center gap-3">
                            <Switch id="one-time" checked={oneTime} onCheckedChange={setOneTime} />
                            <Label htmlFor="one-time">{t('create.oneTime')}</Label>
                        </div>

                        <details className="group rounded-lg border">
                            <summary className="flex cursor-pointer list-none items-start gap-3 rounded-lg p-3 text-sm outline-none hover:bg-muted focus-visible:ring-1 focus-visible:ring-ring [&::-webkit-details-marker]:hidden">
                                <ChevronDownIcon
                                    className="mt-0.5 size-4 shrink-0 text-muted-foreground group-open:rotate-180"
                                    aria-hidden
                                />
                                <span className="grid min-w-0 gap-1">
                                    <span className="font-medium">
                                        {t(offered ? 'create.optionsWithEmail' : 'create.options')}
                                    </span>
                                    {activeOptions.length > 0 && (
                                        <span className="text-muted-foreground">
                                            {t('create.optionsActive', {
                                                options: activeOptions.join(', '),
                                            })}
                                        </span>
                                    )}
                                </span>
                            </summary>
                            <div className="grid gap-8 border-t p-3">
                                <div className="grid gap-3">
                                    <Label htmlFor="password">{t('create.password')}</Label>
                                    <SecretInput
                                        id="password"
                                        value={password}
                                        onChange={(e) => setPassword(e.target.value)}
                                        {...describe('password', 'password-hint')}
                                    />
                                    <p id="password-hint" className="text-sm text-muted-foreground">
                                        {t('create.passwordHint')}
                                    </p>
                                </div>

                                <div className="grid gap-1">
                                    <div className="flex items-center gap-3">
                                        <Switch
                                            id="split"
                                            checked={split}
                                            onCheckedChange={setSplit}
                                            aria-describedby="split-hint"
                                        />
                                        <Label htmlFor="split">{t('create.split')}</Label>
                                    </div>
                                    <p id="split-hint" className="text-sm text-muted-foreground">
                                        {t('create.splitHint')}
                                    </p>
                                </div>

                                {offered && (
                                    <div className="flex items-center gap-3">
                                        <Switch
                                            id="notify"
                                            checked={notify}
                                            onCheckedChange={setNotify}
                                        />
                                        <Label htmlFor="notify">{t('create.notify')}</Label>
                                    </div>
                                )}
                            </div>
                        </details>

                        {progress !== null && (
                            <div className="grid gap-3">
                                <Progress
                                    value={progress * 100}
                                    aria-label={t('create.uploadProgress')}
                                />
                                <p className="text-sm text-muted-foreground">
                                    {t('create.uploading', { percent: Math.floor(progress * 100) })}
                                </p>
                            </div>
                        )}

                        <p className="text-sm text-muted-foreground">{t('create.trustHint')}</p>

                        {error && <ErrorAlert {...error} />}
                    </CardContent>
                    <CardFooter className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-xs text-muted-foreground">
                            {t('create.submitHint')}
                        </span>
                        <Button type="submit" disabled={busy} className="ml-auto">
                            {busy ? t('create.working') : t('create.submit')}
                        </Button>
                    </CardFooter>
                </Card>
            </fieldset>
        </form>
    );
}
