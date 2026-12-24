import { expect, test } from './fixtures.ts';

test.use({ locale: 'de-DE' });

test('a German browser gets the German UI', async ({ page }) => {
    await page.goto('/');
    await expect(page.locator('html')).toHaveAttribute('lang', 'de');
    await expect(page.getByRole('button', { name: 'Geheimen Link erstellen' })).toBeVisible();
});
