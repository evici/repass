import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { AuthBar } from '@/auth/AuthBar';
import { ThemeToggle } from '@/components/ThemeToggle';
import { buttonVariants } from '@/components/ui/button';
import logo from '@/img/repass-logo.svg';
import { cn } from '@/lib/utils';

export function Layout({ children }: { children: ReactNode }) {
    const { t } = useTranslation();
    return (
        <div className="flex min-h-svh flex-col items-center bg-background text-foreground">
            <header className="w-full border-b">
                <div className="flex h-14 items-center justify-between px-4 sm:px-6">
                    <a
                        href="/"
                        className="flex items-center gap-2 text-lg font-semibold tracking-tight"
                    >
                        <img src={logo} alt="" className="size-6" />
                        {t('app.name')}
                    </a>
                    <ThemeToggle />
                </div>
            </header>
            <div className="my-4 px-4 text-center sm:mt-10 sm:mb-6">
                <h1 className="font-medium text-balance sm:text-lg">{t('app.tagline')}</h1>
                <nav className="mt-3 flex flex-wrap items-center justify-center gap-2 text-sm sm:mt-4">
                    <NavLink href="/">{t('nav.share')}</NavLink>
                    <NavLink href="/r/new">{t('nav.request')}</NavLink>
                    <AuthBar />
                </nav>
            </div>
            <main className="w-full max-w-xl px-4 pb-8 sm:pb-16">{children}</main>
            <footer className="mt-auto w-full border-t">
                <div className="flex items-center justify-center gap-2 px-4 py-3 text-sm text-muted-foreground">
                    <a
                        href="https://github.com/evici/repass"
                        target="_blank"
                        rel="noreferrer"
                        className={cn(
                            buttonVariants({ variant: 'link' }),
                            'h-auto p-0 text-muted-foreground',
                        )}
                    >
                        {t('app.name')}
                    </a>
                    <span aria-hidden>{'·'}</span>
                    <a
                        href="https://github.com/evici/repass"
                        target="_blank"
                        rel="noreferrer"
                        aria-label={t('footer.source')}
                        className={cn(
                            buttonVariants({ variant: 'ghost', size: 'icon-xs' }),
                            'text-muted-foreground',
                        )}
                    >
                        <GitHubIcon />
                    </a>
                </div>
            </footer>
        </div>
    );
}

/** A button-style nav link, filled when it is the current page. */
function NavLink({ href, children }: { href: string; children: ReactNode }) {
    const current = location.pathname === href;
    return (
        <a
            href={href}
            aria-current={current ? 'page' : undefined}
            className={buttonVariants({ variant: current ? 'default' : 'outline' })}
        >
            {children}
        </a>
    );
}

/** GitHub's mark (Octicons mark-github); lucide no longer ships brand icons. */
function GitHubIcon() {
    return (
        <svg viewBox="0 0 16 16" fill="currentColor" aria-hidden>
            <path d="M8 0c4.42 0 8 3.58 8 8a8.013 8.013 0 0 1-5.45 7.59c-.4.08-.55-.17-.55-.38 0-.27.01-1.13.01-2.2 0-.75-.25-1.23-.54-1.48 1.78-.2 3.65-.88 3.65-3.95 0-.88-.31-1.59-.82-2.15.08-.2.36-1.02-.08-2.12 0 0-.67-.22-2.2.82-.64-.18-1.32-.27-2-.27-.68 0-1.36.09-2 .27-1.53-1.03-2.2-.82-2.2-.82-.44 1.1-.16 1.92-.08 2.12-.51.56-.82 1.28-.82 2.15 0 3.06 1.86 3.75 3.64 3.95-.23.2-.44.55-.51 1.07-.46.21-1.61.55-2.33-.66-.15-.24-.6-.83-1.23-.82-.67.01-.27.38.01.53.34.19.73.9.82 1.13.16.45.68 1.31 2.69.94 0 .67.01 1.3.01 1.49 0 .21-.15.45-.55.38A7.995 7.995 0 0 1 0 8c0-4.42 3.58-8 8-8Z" />
        </svg>
    );
}
