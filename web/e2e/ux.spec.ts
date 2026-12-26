import type { Page, Route } from '@playwright/test';
import { expect, test } from './fixtures.ts';

const heading = (page: Page, name: string) => page.getByRole('heading', { name, exact: true });

/** Creates a request with the keyboard only; the label field has focus on load. */
async function createRequest(page: Page) {
    await page.goto('/r/new');
    await expect(page.getByLabel('What do you need? (optional)')).toBeFocused();
    await page.keyboard.type('synthetic label');
    await page.keyboard.press('Enter');
    await expect(heading(page, 'Your request is ready')).toBeFocused();
    return {
        respond: await page.getByLabel('Link for the sender').inputValue(),
        inbox: await page.getByLabel('Your inbox link').inputValue(),
    };
}

/** The document must not scroll sideways. */
const expectFits = async (page: Page) =>
    expect(
        await page.evaluate(
            () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
        ),
    ).toBeLessThanOrEqual(0);

test('a secret is created, copied, and revealed with the keyboard alone', async ({ page }) => {
    await page.addInitScript(() => {
        Object.defineProperty(navigator, 'clipboard', {
            value: {
                writeText: async (text: string) => {
                    document.documentElement.dataset.copied = text;
                },
            },
        });
    });
    await page.goto('/');
    await expect(page.getByLabel('Secret', { exact: true })).toBeFocused();
    await page.keyboard.type('synthetic');
    await page.keyboard.press('Control+Enter');
    await expect(heading(page, 'Your secret link is ready')).toBeFocused();

    // The link to send comes first, then the private one.
    const link = page.getByLabel('Link', { exact: true });
    const copyLink = page.getByRole('button', { name: 'Copy link', exact: true });
    await page.keyboard.press('Tab');
    await expect(link).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(copyLink).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.getByRole('status').filter({ hasText: 'Copied' })).toHaveCount(1);
    const url = await link.inputValue();
    expect((await page.locator('html').getAttribute('data-copied')) === url).toBe(true);
    await page.keyboard.press('Tab');
    await expect(page.getByLabel(/Private status link/)).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(page.getByRole('button', { name: 'Copy status link' })).toBeFocused();

    let opens = 0;
    page.on('request', (r) => r.url().endsWith('/open') && opens++);
    await page.goto(url);
    await expect(page.getByRole('button', { name: 'Reveal secret' })).toBeVisible();
    await page.waitForLoadState('networkidle');
    expect(opens).toBe(0);
    await page.getByRole('button', { name: 'Reveal secret' }).focus();
    await page.keyboard.press('Enter');
    await expect(heading(page, 'Secret')).toBeFocused();
    await expect(page.getByLabel('Secret', { exact: true })).toHaveValue('synthetic');
    expect(opens).toBe(1);
});

test('what to send and what to keep are separate, labelled groups', async ({ page }) => {
    await page.goto('/');
    await page.getByLabel('Secret', { exact: true }).fill('synthetic');
    await page.locator('summary').click();
    await page.getByLabel('Send the key separately').click();
    await page.getByRole('button', { name: 'Create secret link' }).click();
    let send = page.getByRole('region', { name: 'Send to the recipient' });
    let keep = page.getByRole('region', { name: 'Keep for yourself' });
    await expect(send.getByRole('textbox')).toHaveCount(2);
    await expect(send.getByLabel('Link', { exact: true })).toHaveAccessibleDescription(
        /different channels/,
    );
    await expect(send.getByRole('button', { name: 'Copy key' })).toBeVisible();
    await expect(keep.getByRole('textbox')).toHaveCount(1);
    await expect(keep.getByLabel('Private status link')).toHaveAccessibleDescription(
        /Keep this link to yourself/,
    );

    await createRequest(page);
    send = page.getByRole('region', { name: "Send to the person you're asking" });
    keep = page.getByRole('region', { name: 'Keep for yourself' });
    await expect(send.getByLabel('Link for the sender')).toBeVisible();
    await expect(send.getByRole('textbox')).toHaveCount(1);
    await expect(keep.getByLabel('Your inbox link')).toHaveAccessibleDescription(
        /only way to read the answer/,
    );
    await expect(keep.getByRole('button', { name: 'Copy inbox link' })).toBeVisible();
});

test('a failed copy says so and selects the value', async ({ page }) => {
    await page.addInitScript(() =>
        Object.defineProperty(navigator, 'clipboard', {
            value: { writeText: () => Promise.reject(new Error('blocked')) },
        }),
    );
    await page.goto('/');
    await page.getByLabel('Secret', { exact: true }).fill('synthetic');
    await page.getByRole('button', { name: 'Create secret link' }).click();
    await page.getByRole('button', { name: 'Copy status link' }).click();
    await expect(page.getByRole('status').filter({ hasText: "Couldn't copy" })).toHaveCount(1);
    const field = page.getByLabel(/Private status link/);
    await expect(field).toBeFocused();
    expect(
        await field.evaluate(
            (el: HTMLInputElement) =>
                el.selectionStart === 0 && el.selectionEnd === el.value.length,
        ),
    ).toBe(true);
});

test('an error moves focus to its field and describes it', async ({ page }) => {
    await page.goto('/');
    const secret = page.getByLabel('Secret', { exact: true });
    const submit = page.getByRole('button', { name: 'Create secret link' });
    for (let i = 0; i < 2; i++) {
        await submit.focus();
        await page.keyboard.press('Enter');
        await expect(secret).toBeFocused();
        await expect(secret).toHaveAttribute('aria-invalid', 'true');
        await expect(secret).toHaveAccessibleDescription(/Enter a secret or choose a file first/);
    }
    await page.keyboard.type('synthetic');
    await page.locator('summary').click();
    await page.getByLabel(/Extra password/).fill('right one');
    await page.keyboard.press('Enter');
    await page.goto(await page.getByLabel('Link', { exact: true }).inputValue());

    const password = page.getByLabel('Password');
    await expect(password).toBeFocused();
    await page.keyboard.type('wrong one');
    await page.keyboard.press('Enter');
    await expect(password).toHaveAccessibleDescription(/^Wrong password\./);
    await expect(password).toBeFocused(); // the form was disabled meanwhile
    await password.fill('right one');
    await page.keyboard.press('Enter');
    await expect(secret).toHaveValue('synthetic');
});

test('a submit that fails keeps the keyboard focus', async ({ page }) => {
    await page.goto('/');
    await page.getByLabel('Secret', { exact: true }).fill('synthetic');
    await page.route('**/api/secrets', (route) => route.abort());
    const submit = page.getByRole('button', { name: 'Create secret link' });
    await submit.focus();
    await page.keyboard.press('Enter');
    await expect(page.getByRole('alert')).toHaveText("Couldn't reach the server. Try again.");
    await expect(submit).toBeFocused();
});

/** Counts the page's form submissions from now on. */
async function countSubmits(page: Page) {
    await page.evaluate(() => {
        const { dataset } = document.documentElement;
        dataset.submits = '0';
        document.addEventListener(
            'submit',
            () => (dataset.submits = String(Number(dataset.submits) + 1)),
            true,
        );
    });
    return async () => Number(await page.locator('html').getAttribute('data-submits'));
}

/** Auto-repeats a key that is already down. */
async function repeat(page: Page, key: string) {
    for (let i = 0; i < 3; i++) await page.keyboard.down(key);
}

test('a held Enter tries a wrong password only once', async ({ page }) => {
    await page.goto('/');
    await page.getByLabel('Secret', { exact: true }).fill('synthetic');
    await page.locator('summary').click();
    await page.getByLabel(/Extra password/).fill('right one');
    await page.getByRole('button', { name: 'Create secret link' }).click();
    await page.goto(await page.getByLabel('Link', { exact: true }).inputValue());

    let opens = 0;
    page.on('request', (r) => r.url().endsWith('/open') && opens++);
    const submits = await countSubmits(page);
    const password = page.getByLabel('Password');
    const reveal = page.getByRole('button', { name: 'Reveal secret' });
    await password.fill('wrong one');
    let tries = 0;
    for (const control of [password, reveal]) {
        await control.focus();
        await page.keyboard.down('Enter');
        tries++;
        await expect(password).toHaveAccessibleDescription(/^Wrong password\./);
        await expect(password).toBeFocused();
        await repeat(page, 'Enter');
        expect(await submits()).toBe(tries);
        await page.keyboard.up('Enter');
        expect(opens).toBe(tries);
        await password.fill('wrong two');
    }
});

test('a held shortcut submits once, and a held Enter still adds lines', async ({ page }) => {
    await page.route('**/api/secrets', (route) => route.abort());
    await page.goto('/');
    const submits = await countSubmits(page);
    const secret = page.getByLabel('Secret', { exact: true });

    // An error moves the focus into the textarea while Enter is still held.
    await page.getByRole('button', { name: 'Create secret link' }).focus();
    await page.keyboard.down('Enter');
    await expect(secret).toBeFocused();
    await repeat(page, 'Enter');
    await page.keyboard.up('Enter');
    await expect(secret).toHaveValue('');
    expect(await submits()).toBe(1);

    await page.keyboard.type('a');
    await page.keyboard.down('Enter');
    await repeat(page, 'Enter');
    await page.keyboard.up('Enter');
    await expect(secret).toHaveValue('a\n\n\n\n');
    expect(await submits()).toBe(1);

    await page.keyboard.down('Control');
    await page.keyboard.down('Enter');
    await expect(page.getByRole('alert')).toHaveText("Couldn't reach the server. Try again.");
    await expect(secret).toBeFocused();
    await repeat(page, 'Enter');
    await page.keyboard.up('Control');
    await repeat(page, 'Enter');
    await page.keyboard.up('Enter');
    expect(await submits()).toBe(2);
    await expect(secret).toHaveValue('a\n\n\n\n');
});

test('a held Enter sends a failing request form once', async ({ page }) => {
    await page.route('**/api/requests', (route) => route.abort());
    await page.goto('/r/new');
    const submits = await countSubmits(page);
    const label = page.getByLabel('What do you need? (optional)');
    await label.focus();
    await page.keyboard.down('Enter');
    await expect(page.getByRole('alert')).toHaveText("Couldn't reach the server. Try again.");
    await expect(label).toBeFocused();
    await repeat(page, 'Enter');
    await page.keyboard.up('Enter');
    expect(await submits()).toBe(1);
});

test('a file over the limit moves focus to Remove, described by name and error', async ({
    page,
}) => {
    const { respond } = await createRequest(page);
    await page.route('**/api/config', async (route) => {
        const response = await route.fetch();
        await route.fulfill({
            response,
            json: { ...(await response.json()), max_file_bytes: 4 },
        });
    });
    for (const [url, submit] of [
        ['/', 'Create secret link'],
        [respond, 'Send secret'],
    ]) {
        await page.goto(url);
        const file = page.locator('input[type=file]');
        await file.setInputFiles({
            name: 'synthetic.txt',
            mimeType: 'text/plain',
            buffer: Buffer.from('synthetic'),
        });
        await page.getByRole('button', { name: submit }).focus();
        await page.keyboard.press('Enter');
        const remove = page.getByRole('button', { name: 'Remove' });
        await expect(remove).toBeFocused();
        await expect(remove).toHaveAccessibleDescription(
            /^synthetic\.txt This file is larger than the 4 .*limit\.$/,
        );
        await page.keyboard.press('Enter');
        await expect(file).toBeFocused();
        await expect(page.getByRole('alert')).toHaveCount(0); // it was about the removed file
    }
});

test('changing the file clears only errors that concern the file', async ({ page }) => {
    const { respond } = await createRequest(page);
    const file = page.locator('input[type=file]');
    const remove = page.getByRole('button', { name: 'Remove' });
    const alert = page.getByRole('alert');
    const synthetic = {
        name: 'synthetic.txt',
        mimeType: 'text/plain',
        buffer: Buffer.from('synthetic'),
    };

    await page.goto('/');
    await page.getByLabel('Secret', { exact: true }).fill('synthetic');
    await page.locator('[aria-labelledby^="expiry-label"]').click();
    await page.getByRole('menuitemradio', { name: 'Custom' }).click();
    const amount = page.getByLabel('Amount');
    await amount.fill('0');
    await page.getByRole('button', { name: 'Create secret link' }).click();
    const expectRangeError = async () => {
        await expect(alert).toHaveText(/^Choose between /);
        await expect(amount).toHaveAttribute('aria-invalid', 'true');
        await expect(amount).toHaveAccessibleDescription(/^Choose between /);
    };
    await expectRangeError();
    await file.setInputFiles(synthetic);
    await expect(remove).toBeFocused();
    await expectRangeError();
    await remove.click();
    await expect(file).toBeFocused();
    await expectRangeError();

    await page.route(/\/api\//, (route) =>
        route.request().method() === 'GET' ? route.fallback() : route.abort(),
    );
    for (const [url, submit] of [
        ['/', 'Create secret link'],
        [respond, 'Send secret'],
    ]) {
        await page.goto(url);
        await page.getByRole('button', { name: submit }).click();
        await expect(alert).toHaveText('Enter a secret or choose a file first.');
        await file.setInputFiles(synthetic);
        await expect(remove).toBeFocused();
        await expect(alert).toHaveCount(0); // a file is chosen now

        await page.getByRole('button', { name: submit }).click();
        await expect(alert).toHaveText("Couldn't reach the server. Try again.");
        await remove.click();
        await expect(file).toBeFocused();
        await expect(alert).toHaveText("Couldn't reach the server. Try again.");
    }
});

for (const { locale, label, labelWithEmail, on, password, key, email, hint, another } of [
    {
        locale: 'en-US',
        label: 'Password and key options',
        labelWithEmail: 'Password, key, and email options',
        on: 'On: ',
        password: 'extra password',
        key: 'separate key',
        email: 'email notification',
        hint: /^The recipient must also enter this/,
        another: 'Create another secret',
    },
    {
        locale: 'de-DE',
        label: 'Optionen für Passwort und Schlüssel',
        labelWithEmail: 'Optionen für Passwort, Schlüssel und E-Mail',
        on: 'Aktiv: ',
        password: 'zusätzliches Passwort',
        key: 'getrennter Schlüssel',
        email: 'E-Mail-Benachrichtigung',
        hint: /^Der Empfänger muss es ebenfalls eingeben/,
        another: 'Weiteres Geheimnis teilen',
    },
]) {
    test.describe(`optional choices, ${locale}`, () => {
        test.use({ locale, viewport: { width: 320, height: 640 } });
        test('are folded away, but named and summarised', async ({ page }) => {
            let user: string | null = 'a@example.com';
            await page.route('**/api/config', async (route) => {
                const response = await route.fetch();
                const auth = { required: false, login: true, user, notify: user !== null };
                await route.fulfill({ response, json: { ...(await response.json()), auth } });
            });
            const bodies: Record<string, unknown>[] = [];
            page.on('request', (r) => {
                if (r.method() === 'POST') bodies.push(r.postDataJSON());
            });
            const summary = page.locator('summary');
            const folded = ['#password', '#split', '#notify'].map((id) => page.locator(id));

            await page.goto('/');
            await expect(summary).toHaveText(labelWithEmail);
            await expect(page.locator('#one-time')).toBeVisible();
            await expect(page.locator('#one-time')).toBeChecked();
            await expect(page.locator('[aria-labelledby^="expiry-label"]')).toBeVisible();
            await expect(page.locator('button[type=submit]')).toHaveCount(1);
            for (const control of folded) await expect(control).toBeHidden();
            await expectFits(page);
            await page.locator('#secret').fill('synthetic');

            await page.locator('#one-time').focus();
            await page.keyboard.press('Tab');
            await expect(summary).toBeFocused();
            await page.keyboard.press('Enter');
            for (const control of folded) await expect(control).toBeVisible();
            await expect(page.getByText(hint)).toBeVisible();
            await page.keyboard.press('Tab');
            await expect(page.locator('#password')).toBeFocused();
            await page.keyboard.type('synthetic pw');
            await expect(summary).toContainText(on + password);
            await page.keyboard.press('Tab');
            await expect(page.locator('#split')).toBeFocused();
            await page.keyboard.press('Space');
            await page.keyboard.press('Tab');
            await expect(page.locator('#notify')).toBeFocused();
            await page.keyboard.press('Space');

            const expectSummary = async () => {
                await expect(summary).toContainText(on + [password, key, email].join(', '));
                await expect(summary).not.toContainText('synthetic');
                await expect(summary).not.toContainText('example.com');
                await expectFits(page);
            };
            await expectSummary();
            await summary.focus();
            await page.keyboard.press('Space');
            for (const control of folded) await expect(control).toBeHidden();
            await expectSummary();

            // The consent ends with the login, also while it is folded away.
            user = null;
            await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
            await expect(summary).toHaveText(label + on + [password, key].join(', '));

            await page.keyboard.press('Control+Enter');
            await expect(page.locator('input[readonly]')).toHaveCount(3);
            expect(bodies).toHaveLength(1);
            expect(bodies[0]).not.toHaveProperty('notify');

            // Only the password is cleared for the next secret.
            await page.getByRole('button', { name: another }).click();
            await expect(summary).toHaveText(label + on + key);
            await summary.click();
            await expect(page.locator('#password')).toHaveValue('');
            await expect(page.locator('#split')).toBeChecked();
        });
    });
}

for (const { locale, privacy, exclusive } of [
    { locale: 'en-US', privacy: /Keep this link private/, exclusive: /Only you/ },
    { locale: 'de-DE', privacy: /Halten Sie diesen Link geheim/, exclusive: /Nur Sie/ },
]) {
    test.describe(`the status page, ${locale}`, () => {
        test.use({ locale });
        test('asks to keep its link private', async ({ page }) => {
            await page.goto('/');
            await page.locator('#secret').fill('synthetic');
            await page.locator('button[type=submit]').click();
            const links = page.locator('input[readonly]');
            await expect(links).toHaveCount(2);
            await page.goto(await links.nth(1).inputValue());
            const main = page.getByRole('main');
            await expect(main).toContainText(privacy);
            await expect(main).not.toContainText(exclusive);
        });
    });
}

for (const { locale, warning, reader, exclusive } of [
    {
        locale: 'en-US',
        warning: /can't confirm who is asking/,
        reader: /[Aa]nyone with .*inbox link can open/,
        exclusive: /Only (you|the person)/,
    },
    {
        locale: 'de-DE',
        warning: /kann nicht bestätigen, wer Sie fragt/,
        reader: /Jeder mit .*Abruflink .*kann .*öffnen/,
        exclusive: /Nur (Sie|die Person)/,
    },
]) {
    test.describe(`who can read an answer, ${locale}`, () => {
        test.use({ locale });
        test('is whoever has the inbox link', async ({ page }) => {
            await page.goto('/r/new');
            await page.locator('#label').fill('synthetic label');
            await page.locator('button[type=submit]').click();
            const links = page.locator('input[readonly]');
            await expect(links).toHaveCount(2);
            const respond = await links.nth(0).inputValue();
            const inbox = await links.nth(1).inputValue();

            const main = page.getByRole('main');
            await page.goto(respond);
            await expect(page.locator('#secret')).toBeFocused();
            await expect(page.locator('#secret')).toHaveAccessibleDescription(warning);
            await expect(main).toContainText(reader);
            await expect(main).not.toContainText(exclusive);
            await page.locator('#secret').fill('synthetic answer');
            await page.locator('button[type=submit]').click();
            await expect(page.locator('#secret')).toHaveCount(0);
            await expect(main).toContainText(reader);
            await expect(main).not.toContainText(exclusive);

            await page.goto(inbox);
            await expect(main).toContainText(/Anyone with this link|Jeder mit diesem Link/);
            await expect(main).not.toContainText(exclusive);
        });
    });
}

test('burning can be cancelled and confirmed with the keyboard', async ({ page }) => {
    await page.goto('/');
    await page.getByLabel('Secret', { exact: true }).fill('synthetic');
    await page.getByRole('button', { name: 'Create secret link' }).click();
    const status = await page.getByLabel(/Private status link/).inputValue();
    const { inbox } = await createRequest(page);
    for (const [url, name] of [
        [status, 'Burn secret'],
        [inbox, 'Burn request'],
    ]) {
        await page.goto(url);
        const burn = page.getByRole('button', { name });
        await burn.focus();
        await page.keyboard.press('Enter');
        await expect(page.getByRole('button', { name: 'Cancel' })).toBeFocused(); // the safe choice
        await page.keyboard.press('Enter');
        await expect(burn).toBeFocused();
        await page.keyboard.press('Enter');
        await page.keyboard.press('Shift+Tab');
        await expect(page.getByRole('button', { name: 'Burn it' })).toBeFocused();
        await page.keyboard.press('Enter');
        await expect(page.getByText('Burned', { exact: true })).toBeVisible();
        await expect(page.getByRole('button', { name: 'Refresh' })).toBeFocused();
    }
});

test('a request is answered with the keyboard, and a chosen file can be removed', async ({
    page,
}) => {
    const { respond, inbox } = await createRequest(page);
    await page.goto(respond);
    await expect(page.getByText(/can't confirm who is asking/)).toBeVisible();
    const file = page.locator('input[type=file]');
    await file.setInputFiles({
        name: 'synthetic.txt',
        mimeType: 'text/plain',
        buffer: Buffer.from('synthetic'),
    });
    const remove = page.getByRole('button', { name: 'Remove' });
    await expect(remove).toBeFocused();
    await expect(remove).toHaveAccessibleDescription('synthetic.txt');
    await page.keyboard.press('Enter');
    await expect(file).toBeFocused();
    await page.getByLabel('Secret', { exact: true }).focus();
    await page.keyboard.type('synthetic answer');
    await page.keyboard.press('Control+Enter');
    await expect(page.getByText(/^Sent\./)).toBeVisible();

    await page.goto(inbox);
    await page.getByRole('button', { name: 'Open answer' }).focus();
    await page.keyboard.press('Enter');
    await expect(heading(page, 'Answer')).toBeFocused();
    await expect(page.getByLabel('Secret', { exact: true })).toHaveValue('synthetic answer');
});

const olderServer = async (route: Route) => {
    if (route.request().method() !== 'POST') return route.fallback();
    const response = await route.fetch();
    const { expires_at: _, ...json } = await response.json();
    await route.fulfill({ response, json });
};

for (const { locale, exact, approximate } of [
    {
        locale: 'en-US',
        exact: /expires Jan 15, 2030/,
        approximate: /expires around .*device's clock/,
    },
    {
        locale: 'de-DE',
        exact: /läuft ab: 15\.01\.2030/,
        approximate: /läuft ungefähr .*Uhr dieses Geräts/,
    },
]) {
    test.describe(locale, () => {
        test.use({ locale, timezoneId: 'UTC' });
        test('the shown expiry is the server one, or marked approximate', async ({ page }) => {
            const known = async (route: Route) => {
                if (route.request().method() !== 'POST') return route.fallback();
                const response = await route.fetch();
                const json = { ...(await response.json()), expires_at: '2030-01-15T12:00:00Z' };
                await route.fulfill({ response, json });
            };
            for (const [path, api] of [
                ['/', '**/api/secrets'],
                ['/r/new', '**/api/requests'],
            ]) {
                for (const [server, shown, hidden] of [
                    [known, exact, approximate],
                    [olderServer, approximate, exact],
                ] as const) {
                    await page.route(api, server);
                    await page.goto(path);
                    await page.locator('#secret, #label').fill('synthetic');
                    await page.locator('button[type=submit]').click();
                    await expect(page.getByText(shown)).toBeVisible();
                    await expect(page.getByText(hidden)).toHaveCount(0);
                    await page.unroute(api, server);
                }
            }
        });
    });
}

for (const locale of ['en-US', 'de-DE']) {
    test.describe(`on a small phone, ${locale}`, () => {
        test.use({ locale, viewport: { width: 320, height: 640 }, hasTouch: true });
        test('every page fits, with room to read the links', async ({ page }) => {
            await page.goto('/');
            await expect(page.locator('#secret')).toBeInViewport({ ratio: 1 });
            await expectFits(page);
            await page.locator('#secret').fill('synthetic');
            await page.locator('summary').click();
            await expectFits(page);
            await page.locator('#split').click();
            await page.locator('button[type=submit]').click();
            const shown = page.locator('input[readonly]');
            await expect(shown).toHaveCount(3);
            await expectFits(page);
            for (const field of await shown.all())
                expect((await field.boundingBox())!.width).toBeGreaterThan(100);
            const share = await shown.nth(0).inputValue();
            const status = await shown.nth(2).inputValue();

            await page.goto('/r/new');
            await expectFits(page);
            await page.locator('#label').fill('synthetic label');
            await page.locator('button[type=submit]').click();
            await expect(shown).toHaveCount(2);
            await expectFits(page);
            const respond = await shown.nth(0).inputValue();
            const inbox = await shown.nth(1).inputValue();
            for (const url of [share, status, respond, inbox]) {
                await page.goto(url);
                await expect(page.locator('main button').first()).toBeVisible();
                await expectFits(page);
            }
        });
    });
}
