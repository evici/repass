import { useSyncExternalStore } from 'react';
import { useTranslation } from 'react-i18next';
import { MoonIcon, SunIcon } from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
    DropdownMenu,
    DropdownMenuContent,
    DropdownMenuRadioGroup,
    DropdownMenuRadioItem,
    DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { getTheme, isDark, setTheme, subscribeTheme, type Theme } from '@/lib/theme';

const THEMES = ['light', 'dark', 'system'] as const;

/** Light / dark / system menu. Non-modal: a modal menu injects <style>, which the CSP blocks. */
export function ThemeToggle() {
    const { t } = useTranslation();
    const theme = useSyncExternalStore(subscribeTheme, getTheme);
    const dark = useSyncExternalStore(subscribeTheme, isDark);
    return (
        <DropdownMenu modal={false}>
            <DropdownMenuTrigger asChild>
                <Button variant="ghost" size="icon" aria-label={t('theme.label')}>
                    {dark ? <MoonIcon /> : <SunIcon />}
                </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
                <DropdownMenuRadioGroup value={theme} onValueChange={(v) => setTheme(v as Theme)}>
                    {THEMES.map((v) => (
                        <DropdownMenuRadioItem key={v} value={v}>
                            {t(`theme.${v}`)}
                        </DropdownMenuRadioItem>
                    ))}
                </DropdownMenuRadioGroup>
            </DropdownMenuContent>
        </DropdownMenu>
    );
}
