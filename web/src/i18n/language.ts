export const LANGUAGES = ['en', 'de'] as const;

export type Language = (typeof LANGUAGES)[number];

/** The first of the browser's preferred languages the UI is translated into, else English. */
export function pickLanguage(preferred: readonly string[]): Language {
    for (const tag of preferred) {
        const base = tag.toLowerCase().split('-')[0];
        const match = LANGUAGES.find((l) => l === base);
        if (match) return match;
    }
    return 'en';
}
