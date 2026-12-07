import { useTranslation } from 'react-i18next';
import type { AuthState } from '@/api';
import { Button } from '@/components/ui/button';
import { Card, CardDescription, CardFooter, CardHeader, CardTitle } from '@/components/ui/card';

/** Shown instead of a create form when the server requires login and the visitor has none. */
export function LoginRequired({ auth }: { auth: AuthState }) {
    const { t } = useTranslation();
    return (
        <Card>
            <CardHeader>
                <CardTitle>{t('auth.requiredTitle')}</CardTitle>
                <CardDescription>
                    {auth.login ? t('auth.required') : t('auth.requiredNoLogin')}
                </CardDescription>
            </CardHeader>
            {auth.login && (
                <CardFooter>
                    <Button asChild>
                        <a href="/auth/login">{t('auth.login')}</a>
                    </Button>
                </CardFooter>
            )}
        </Card>
    );
}
