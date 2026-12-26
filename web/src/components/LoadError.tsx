import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { useKeepFocus } from '@/lib/useKeepFocus';

export function ErrorAlert({ id, message }: { id?: string; message: string }) {
    return (
        <Alert variant="destructive" id={id}>
            <AlertDescription>{message}</AlertDescription>
        </Alert>
    );
}

/** Shown when a page's first load failed. onRefresh loads again and doesn't reject. */
export function LoadError({
    message,
    onRefresh,
}: {
    message: string;
    onRefresh: () => Promise<unknown>;
}) {
    const { t } = useTranslation();
    const [busy, setBusy] = useState(false);
    useKeepFocus(busy);
    const refresh = async () => {
        setBusy(true);
        await onRefresh();
        setBusy(false);
    };
    return (
        <div className="grid justify-items-start gap-6">
            <ErrorAlert message={message} />
            <Button variant="outline" disabled={busy} onClick={refresh}>
                {busy ? t('status.refreshing') : t('status.refresh')}
            </Button>
        </div>
    );
}
