// Light, dark, or system (follow the OS colour scheme). shadcn's dark variant keys off
// the .dark class on <html>. public/theme.js applies the saved choice before first paint.
export type Theme = 'light' | 'dark' | 'system';

const KEY = 'theme';
const os = matchMedia('(prefers-color-scheme: dark)');
const listeners = new Set<() => void>();

// localStorage throws when the browser blocks storage; the choice then lasts until reload.
function saved(): Theme {
    try {
        const t = localStorage.getItem(KEY);
        return t === 'light' || t === 'dark' ? t : 'system';
    } catch {
        return 'system';
    }
}

let theme = saved();

export const getTheme = () => theme;
export const isDark = () => (theme === 'system' ? os.matches : theme === 'dark');

export function applyTheme() {
    document.documentElement.classList.toggle('dark', isDark());
    listeners.forEach((l) => l());
}

export function setTheme(t: Theme) {
    theme = t;
    try {
        if (t === 'system') localStorage.removeItem(KEY);
        else localStorage.setItem(KEY, t);
    } catch {
        // storage is blocked
    }
    applyTheme();
}

export function subscribeTheme(listener: () => void) {
    listeners.add(listener);
    return () => listeners.delete(listener);
}

os.addEventListener('change', applyTheme);
// Another tab changed the choice.
addEventListener('storage', (e) => {
    if (e.key !== KEY && e.key !== null) return;
    theme = saved();
    applyTheme();
});
