import { useTranslation } from 'react-i18next';
import { CopyField } from '@/components/CopyField';
import { LinkGroup } from '@/components/LinkGroup';
import { ResultTitle } from '@/components/ResultTitle';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardFooter, CardHeader } from '@/components/ui/card';
import { formatTime } from '@/lib/format';
import { type CreatedSecret, secretURL, statusURL } from '@/secrets';

export function Created({
    secret,
    split,
    oneTime,
    onAnother,
}: {
    secret: CreatedSecret;
    split: boolean;
    oneTime: boolean;
    onAnother: () => void;
}) {
    const { t, i18n } = useTranslation();
    const { at, approximate } = secret.expiry;
    return (
        <Card>
            <CardHeader>
                <ResultTitle>{t('created.title')}</ResultTitle>
                <CardDescription>
                    {oneTime && `${t('created.oneTimeHint')} `}
                    {t(approximate ? 'created.expiresAround' : 'created.expiresHint', {
                        when: formatTime(at, i18n.language),
                    })}
                </CardDescription>
            </CardHeader>
            <CardContent className="grid gap-6">
                <LinkGroup kind="send" title={t('created.sendTitle')}>
                    <CopyField
                        label={t('created.link')}
                        value={split ? secretURL(secret.id) : secretURL(secret.id, secret.key)}
                        copyLabel={t('created.copyLink')}
                        primary
                        hint={
                            <>
                                {split && `${t('created.linkOnlyHint')} `}
                                {t('created.recipientHint')}
                            </>
                        }
                    />
                    {split && (
                        <CopyField
                            label={t('created.key')}
                            value={secret.key}
                            copyLabel={t('created.copyKey')}
                        />
                    )}
                </LinkGroup>
                <LinkGroup kind="keep" title={t('created.keepTitle')}>
                    <CopyField
                        label={t('created.status')}
                        value={statusURL(secret)}
                        copyLabel={t('created.copyStatus')}
                        hint={t('created.statusHint')}
                    />
                </LinkGroup>
            </CardContent>
            <CardFooter>
                <Button variant="outline" onClick={onAnother}>
                    {t('created.another')}
                </Button>
            </CardFooter>
        </Card>
    );
}
