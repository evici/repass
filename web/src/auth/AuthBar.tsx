import { useTranslation } from 'react-i18next';
import { logout } from '@/api';
import { Button, buttonVariants } from '@/components/ui/button';
import { loadConfig, useConfig } from '@/config';

/** Log in / log out, shown when the server has OIDC login. */
export function AuthBar() {
    const { t } = useTranslation();
    const { config, error, outdated } = useConfig();
    const auth = config?.auth; // the page shows a failed first load

    if (!auth?.login) return null;
    // Who is logged in now is unknown: offer to check again, not to act on it.
    if (outdated && error) {
        return (
            <Button variant="link" onClick={loadConfig}>
                {t('status.refresh')}
            </Button>
        );
    }
    if (!auth.user) {
        return (
            <a href="/auth/login" className={buttonVariants({ variant: 'link' })}>
                {t('auth.login')}
            </a>
        );
    }
    return (
        <span className="flex items-center gap-2 text-muted-foreground">
            {t('auth.signedInAs', { user: auth.user })}
            <Button
                variant="link"
                disabled={outdated}
                onClick={() => logout().finally(() => location.reload())}
            >
                {t('auth.logout')}
            </Button>
        </span>
    );
}
