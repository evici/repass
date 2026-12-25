import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';

export function ErrorAlert({ message }: { message: string }) {
    return (
        <Alert variant="destructive">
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
