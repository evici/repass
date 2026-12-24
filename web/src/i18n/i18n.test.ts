import { describe, expect, it } from 'vitest';
import de from './de.json';
import en from './en.json';
import { pickLanguage } from './language';

type Tree = { [key: string]: string | Tree };

/** Every string by its dotted key, e.g. "create.title". */
function flatten(tree: Tree, prefix = ''): Record<string, string> {
    return Object.assign(
        {},
        ...Object.entries(tree).map(([k, v]) =>
            typeof v === 'string' ? { [prefix + k]: v } : flatten(v, `${prefix}${k}.`),
        ),
    );
}

const placeholders = (s: string) => (s.match(/{{\w+}}/g) ?? []).sort();

describe('de.json', () => {
    const source = flatten(en);
    const translated = flatten(de);

    it('has the same keys as en.json', () => {
        expect(Object.keys(translated)).toEqual(Object.keys(source));
    });

    it('has the same placeholders as en.json', () => {
        for (const [key, text] of Object.entries(source)) {
            expect(placeholders(translated[key]), key).toEqual(placeholders(text));
        }
    });
});

describe('pickLanguage', () => {
    it.each([
        [['de-AT', 'en'], 'de'],
        [['en-US', 'de'], 'en'],
        [['fr', 'de', 'en'], 'de'],
        [['fr'], 'en'],
        [[], 'en'],
    ])('%j -> %s', (preferred, want) => {
        expect(pickLanguage(preferred)).toBe(want);
    });
});
