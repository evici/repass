import { useTranslation } from 'react-i18next';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';

export function NotFound() {
    const { t } = useTranslation();
    return (
        <Alert>
            <AlertTitle>{t('notFound.title')}</AlertTitle>
            <AlertDescription>
                <a href="/" className="underline">
                    {t('notFound.home')}
                </a>
            </AlertDescription>
        </Alert>
    );
}
