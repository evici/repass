import { type FormEvent, useCallback, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ApiError, requestInfo } from '@/api';
import { FileDrop } from '@/components/FileDrop';
import { LoadError } from '@/components/LoadError';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import {
    Card,
    CardContent,
    CardDescription,
    CardFooter,
    CardHeader,
    CardTitle,
} from '@/components/ui/card';
import { Label } from '@/components/ui/label';
import { Progress } from '@/components/ui/progress';
import { Textarea } from '@/components/ui/textarea';
import { loadConfig, useConfig } from '@/config';
import { type Bytes, fromB64 } from '@/crypto/envelope';
import { errorKey } from '@/lib/errors';
import { formatBytes } from '@/lib/format';
import { useStatusRead } from '@/lib/useStatusRead';
import { BadLinkError, openRequestLabel, respond, UploadExpiredError } from '@/requests';
import { metaFits } from '@/secrets';
import { Message } from './Reveal';

function pubFromFragment(): Bytes | null {
    try {
        const pub = fromB64(location.hash.slice(1));
        return pub.length === 32 ? pub : null;
    } catch {
        return null;
    }
}

/** The page for the person asked: shows the label and sends one answer. */
export function RequestRespond({ id }: { id: string }) {
    const { t, i18n } = useTranslation();
    const [reqPub] = useState(pubFromFragment);
    const read = useCallback(async () => {
        const info = await requestInfo(id);
        return {
            open: info.state === 'open',
            label: info.label ? await openRequestLabel(reqPub!, info.label) : '',
        };
    }, [id, reqPub]);
    const {
        data: info,
        error: infoError,
        load: loadInfo,
    } = useStatusRead(reqPub && read, { onVisible: false });
    const { config, error: configError } = useConfig();
    // How submitting ended. It is final: no read of the request overrides it.
    const [outcome, setOutcome] = useState<'sent' | 'answered' | 'gone' | null>(null);
    const [text, setText] = useState('');
    const [file, setFile] = useState<File>();
    const [progress, setProgress] = useState<number | null>(null);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');

    if (outcome === 'sent')
        return <Message title={t('respond.sentTitle')} body={t('respond.sent')} />;
    if (!reqPub || infoError instanceof BadLinkError)
        return <Message title={t('respond.unavailableTitle')} body={t('respond.badLink')} />;
    if (outcome === 'gone' || (infoError instanceof ApiError && infoError.code === 'not_found'))
        return <Message title={t('respond.unavailableTitle')} body={t('respond.gone')} />;
    if (outcome === 'answered' || info?.open === false)
        return <Message title={t('respond.unavailableTitle')} body={t('respond.answered')} />;
    if (!info || !config) {
        const failure = infoError ?? (config ? null : configError);
        if (!failure)
            return <p className="text-center text-muted-foreground">{t('common.loading')}</p>;
        return (
            <LoadError
                message={t(errorKey(failure))}
                onRefresh={() => Promise.all([info ?? loadInfo(), config ?? loadConfig()])}
            />
        );
    }

    const submit = async (e: FormEvent) => {
        e.preventDefault();
        if (busy) return;
        setError('');
        if (text === '' && !file) return setError(t('create.empty'));
        const tooLarge = t('create.fileTooLarge', {
            max: formatBytes(config.max_file_bytes, i18n.language),
        });
        if (file && file.size > config.max_file_bytes) return setError(tooLarge);
        if (!metaFits(text, file, config.max_text_bytes))
            return setError(t(file ? 'create.noteTooLong' : 'create.tooLong'));
        setBusy(true);
        try {
            await respond({ id, reqPub, text, file, onProgress: setProgress });
            setOutcome('sent');
        } catch (err) {
            const code = err instanceof ApiError ? err.code : '';
            if (err instanceof UploadExpiredError) {
                await loadInfo(); // is the request still open?
                setError(t('create.uploadExpired'));
            } else if (code === 'already_answered') setOutcome('answered');
            else if (code === 'not_found') setOutcome('gone');
            else if (code === 'too_large') setError(file ? tooLarge : t('errors.too_large'));
            else setError(t(errorKey(err)));
        } finally {
            setBusy(false);
            setProgress(null);
        }
    };

    return (
        <form onSubmit={submit} noValidate>
            <fieldset disabled={busy} className="contents">
                <Card>
                    <CardHeader>
                        <CardTitle>{t('respond.title')}</CardTitle>
                        <CardDescription>{t('respond.description')}</CardDescription>
                    </CardHeader>
                    <CardContent className="grid gap-8">
                        {info.label && (
                            <div className="grid gap-1">
                                <p className="text-sm text-muted-foreground">
                                    {t('respond.asked')}
                                </p>
                                <p className="font-medium break-words" data-testid="request-label">
                                    {info.label}
                                </p>
                            </div>
                        )}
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
                                className="min-h-36 font-mono"
                                spellCheck={false}
                                autoComplete="off"
                            />
                            <FileDrop file={file} onChange={setFile} />
                            <p className="text-sm text-muted-foreground">
                                {t('create.fileLimit', {
                                    max: formatBytes(config.max_file_bytes, i18n.language),
                                })}
                            </p>
                        </div>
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
                        {error && (
                            <Alert variant="destructive">
                                <AlertDescription>{error}</AlertDescription>
                            </Alert>
                        )}
                    </CardContent>
                    <CardFooter className="justify-end">
                        <Button type="submit" disabled={busy}>
                            {busy ? t('create.working') : t('respond.submit')}
                        </Button>
                    </CardFooter>
                </Card>
            </fieldset>
        </form>
    );
}
