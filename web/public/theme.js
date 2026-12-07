// Applies the saved theme before first paint, so a dark page doesn't flash light.
// It is a file rather than an inline script because the CSP allows only 'self' scripts.
// Keep in step with src/lib/theme.ts, which takes over once the app loads.
var theme = null;
try {
    theme = localStorage.getItem('theme');
} catch {}
if (theme === 'dark' || (theme !== 'light' && matchMedia('(prefers-color-scheme: dark)').matches)) {
    document.documentElement.classList.add('dark');
}
