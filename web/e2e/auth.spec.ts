import { expect, test } from './fixtures.ts';

// R11: the e2e server logs in through the mock OIDC provider (internal/auth/oidctest),
// which approves at once as user@example.com.
test('R11: log in with OIDC and log out', async ({ page }) => {
    await page.goto('/');
    await page.getByRole('link', { name: 'Log in' }).click();
    await expect(page.getByText('Signed in as user@example.com')).toBeVisible();
    await expect(page).toHaveURL(/\/$/);
    const session = (await page.context().cookies()).find((c) => c.name === 'repass_session');
    expect(session).toMatchObject({ httpOnly: true, sameSite: 'Lax' });

    await page.getByRole('button', { name: 'Log out' }).click();
    await expect(page.getByRole('link', { name: 'Log in' })).toBeVisible();
    expect(
        (await page.context().cookies()).find((c) => c.name === 'repass_session'),
    ).toBeUndefined();
});

test('R11.2: with auth required, an anonymous visitor is asked to log in before creating', async ({
    page,
}) => {
    await page.route('/api/config', async (route) => {
        const res = await route.fetch();
        const cfg = await res.json();
        await route.fulfill({
            response: res,
            json: { ...cfg, auth: { ...cfg.auth, required: true, user: null } },
        });
    });
    for (const path of ['/', '/r/new']) {
        await page.goto(path);
        await expect(page.getByText('Log in to continue')).toBeVisible();
        await expect(page.getByRole('main').getByRole('link', { name: 'Log in' })).toHaveAttribute(
            'href',
            '/auth/login',
        );
        await expect(page.getByRole('button', { name: /Create/ })).toHaveCount(0);
    }
});

// R12.1/R12.2: the e2e server has an SMTP relay set, so a logged-in user may ask to be emailed;
// an anonymous visitor isn't offered the option.
test('R12: only a logged-in creator is offered email notification', async ({ page }) => {
    for (const path of ['/', '/r/new']) {
        await page.goto(path);
        await expect(page.getByRole('button', { name: /^Create/ })).toBeVisible();
        await expect(page.getByLabel(/^Email me/)).toHaveCount(0);
    }

    await page.goto('/auth/login');
    await expect(page.getByText('Signed in as user@example.com')).toBeVisible();
    const bodies: Record<string, unknown>[] = [];
    page.on('request', (r) => {
        if (
            r.method() === 'POST' &&
            ['/api/secrets', '/api/requests'].includes(new URL(r.url()).pathname)
        )
            bodies.push(r.postDataJSON());
    });

    await page.getByLabel('Secret', { exact: true }).fill('hunter2');
    await page.locator('summary').click();
    await page.getByLabel("Email me when it's opened").click();
    await page.getByRole('button', { name: 'Create secret link' }).click();
    await expect(page.getByLabel('Link', { exact: true })).toBeVisible();

    await page.goto('/r/new');
    await page.getByLabel("Email me when it's answered").click();
    await page.getByRole('button', { name: 'Create request' }).click();
    await expect(page.getByLabel('Your inbox link')).toBeVisible();

    expect(bodies.map((b) => b.notify)).toEqual([true, true]);
});

// R14.2: pages are served with the security headers (the CSP fixture checks that nothing breaks it).
test('R14.2: security headers', async ({ page }) => {
    const res = await page.goto('/');
    const h = res!.headers();
    expect(h['content-security-policy']).toContain("script-src 'self' 'wasm-unsafe-eval'");
    expect(h['content-security-policy']).toContain("frame-ancestors 'none'");
    expect(h['referrer-policy']).toBe('no-referrer');
    expect(h['x-content-type-options']).toBe('nosniff');
});
