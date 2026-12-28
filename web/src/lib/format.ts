const UNITS = ['byte', 'kilobyte', 'megabyte', 'gigabyte'] as const;

/** A date and time (unix ms) in this device's time zone. */
export const formatTime = (ms: number, locale: string) =>
    new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'short' }).format(ms);

/** A byte count for display, e.g. "4.2 MB" (binary multiples). */
export function formatBytes(n: number, locale: string): string {
    let i = 0;
    while (n >= 1024 && i < UNITS.length - 1) {
        n /= 1024;
        i++;
    }
    return new Intl.NumberFormat(locale, {
        style: 'unit',
        unit: UNITS[i],
        unitDisplay: 'short',
        maximumFractionDigits: i === 0 ? 0 : 1,
    }).format(n);
}
