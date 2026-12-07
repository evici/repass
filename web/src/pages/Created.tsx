import { useTranslation } from 'react-i18next';
import { CopyField } from '@/components/CopyField';
import { Button } from '@/components/ui/button';
import {
    Card,
    CardContent,
    CardDescription,
    CardFooter,
    CardHeader,
    CardTitle,
} from '@/components/ui/card';
import { type CreatedSecret, secretURL, statusURL } from '@/secrets';

export function Created({
    secret,
    split,
    oneTime,
    expiresAt,
    onAnother,
}: {
    secret: CreatedSecret;
    split: boolean;
    oneTime: boolean;
    expiresAt: number; // unix ms
    onAnother: () => void;
}) {
    const { t, i18n } = useTranslation();
    const when = new Intl.DateTimeFormat(i18n.language, {
        dateStyle: 'medium',
        timeStyle: 'short',
    }).format(expiresAt);
    return (
        <Card>
            <CardHeader>
                <CardTitle>{t('created.title')}</CardTitle>
                <CardDescription>
                    {oneTime && `${t('created.oneTimeHint')} `}
                    {t('created.expiresHint', { when })}
                </CardDescription>
            </CardHeader>
            <CardContent className="grid gap-6">
                <CopyField
                    label={t('created.link')}
                    value={split ? secretURL(secret.id) : secretURL(secret.id, secret.key)}
                />
                {split && (
                    <>
                        <CopyField label={t('created.key')} value={secret.key} />
                        <p className="text-sm text-muted-foreground">{t('created.linkOnlyHint')}</p>
                    </>
                )}
                <div className="grid gap-3">
                    <CopyField label={t('created.status')} value={statusURL(secret)} />
                    <p className="text-sm text-muted-foreground">{t('created.statusHint')}</p>
                </div>
            </CardContent>
            <CardFooter>
                <Button variant="outline" onClick={onAnother}>
                    {t('created.another')}
                </Button>
            </CardFooter>
        </Card>
    );
}
