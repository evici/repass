import type { Page } from '@playwright/test';
import { expect, test } from './fixtures.ts';

const html = (page: Page) => page.locator('html');

async function chooseTheme(page: Page, name: 'Light' | 'Dark' | 'System') {
    await page.getByRole('banner').getByRole('button', { name: 'Theme' }).click();
    await page.getByRole('menuitemradio', { name }).click();
    await expect(page.getByRole('menu')).toHaveCount(0); // a click during the close animation is ignored
}

test('the header shows the brand and a theme menu whose choice persists across reloads', async ({
    page,
}) => {
    await page.emulateMedia({ colorScheme: 'light' });
    await page.goto('/r/new');
    await expect(page.getByRole('banner').getByRole('link', { name: 'repass' })).toHaveAttribute(
        'href',
        '/',
    );
    await expect(html(page)).not.toHaveClass(/dark/);

    await chooseTheme(page, 'Dark');
    await expect(html(page)).toHaveClass(/dark/);
    await page.reload();
    await expect(html(page)).toHaveClass(/dark/);

    await chooseTheme(page, 'Light');
    await expect(html(page)).not.toHaveClass(/dark/);
});

test('without a saved choice, or after choosing System, the theme follows the OS', async ({
    page,
}) => {
    await page.emulateMedia({ colorScheme: 'dark' });
    await page.goto('/');
    await expect(html(page)).toHaveClass(/dark/);
    await page.emulateMedia({ colorScheme: 'light' });
    await expect(html(page)).not.toHaveClass(/dark/);

    await chooseTheme(page, 'Dark');
    await page.emulateMedia({ colorScheme: 'light' });
    await expect(html(page)).toHaveClass(/dark/);

    await chooseTheme(page, 'System');
    await expect(html(page)).not.toHaveClass(/dark/);
    await page.emulateMedia({ colorScheme: 'dark' });
    await expect(html(page)).toHaveClass(/dark/);
});

test('a saved dark theme applies before the app script runs, so the page never flashes light', async ({
    page,
}) => {
    await page.emulateMedia({ colorScheme: 'light' });
    await page.goto('/');
    await chooseTheme(page, 'Dark');
    await page.route('**/assets/*.js', (route) => route.abort());
    await page.reload();
    await expect(html(page)).toHaveClass(/dark/);
});

test('a theme change applies in other open tabs', async ({ page, context }) => {
    await page.emulateMedia({ colorScheme: 'light' });
    await page.goto('/');
    const other = await context.newPage();
    await other.emulateMedia({ colorScheme: 'light' });
    await other.goto('/r/new');
    await chooseTheme(page, 'Dark');
    await expect(html(other)).toHaveClass(/dark/);
    await chooseTheme(page, 'System');
    await expect(html(other)).not.toHaveClass(/dark/);
});

test('the footer says what repass is and links to the source', async ({ page }) => {
    await page.goto('/');
    const footer = page.getByRole('contentinfo');
    await expect(footer.getByRole('link', { name: 'repass', exact: true })).toHaveAttribute(
        'href',
        'https://github.com/evici/repass',
    );
    await expect(footer.getByRole('link', { name: 'repass on GitHub' })).toHaveAttribute(
        'href',
        'https://github.com/evici/repass',
    );
});

test('the app still renders when storage is blocked', async ({ page }) => {
    await page.addInitScript(() =>
        Object.defineProperty(window, 'localStorage', {
            get() {
                throw new DOMException('blocked', 'SecurityError');
            },
        }),
    );
    await page.goto('/');
    await expect(page.getByRole('button', { name: 'Create secret link' })).toBeVisible();
    await chooseTheme(page, 'Dark');
    await expect(html(page)).toHaveClass(/dark/);
    await expect(page.getByRole('button', { name: 'Create secret link' })).toBeVisible();
});
