import i18n from 'i18next';
import { initReactI18next } from 'react-i18next';
import de from './de.json';
import en from './en.json';
import { type Language, pickLanguage } from './language';

declare module 'i18next' {
    interface CustomTypeOptions {
        resources: { translation: typeof en };
    }
}

const resources: Record<Language, { translation: typeof en }> = {
    en: { translation: en },
    de: { translation: de },
};

i18n.use(initReactI18next).init({
    lng: pickLanguage(navigator.languages),
    fallbackLng: 'en',
    resources,
    interpolation: { escapeValue: false }, // React escapes
});

export default i18n;
