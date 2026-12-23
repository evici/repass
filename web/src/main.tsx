import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import i18n from './i18n';
import './index.css';
import App from './App.tsx';
import { applyTheme } from './lib/theme';

applyTheme();

document.documentElement.lang = i18n.language;
document.title = i18n.t('app.name');

createRoot(document.getElementById('root')!).render(
    <StrictMode>
        <App />
    </StrictMode>,
);
