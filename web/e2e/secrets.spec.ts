import { readFileSync } from 'node:fs';
import type { Browser, Page, Request } from '@playwright/test';
import { expect, test } from './fixtures.ts';

const vectors = JSON.parse(
    readFileSync(new URL('../../testdata/vectors/envelope.json', import.meta.url), 'utf8'),
);
const hexToB64 = (h: string) => Buffer.from(h, 'hex').toString('base64url');

interface Made {
    link: string;
    key: string; // key string, from the link fragment or the separate key field
}

async function createSecret(
    page: Page,
    opts: { text: string; password?: string; split?: boolean; expiry?: string },
) {
    await page.goto('/');
    await page.getByLabel('Secret', { exact: true }).fill(opts.text);
    if (opts.expiry) {
        await page.getByLabel('Expires after').click();
        await page.getByRole('menuitemradio', { name: opts.expiry }).click();
    }
    if (opts.password || opts.split) await page.locator('summary').click();
    if (opts.password) await page.getByLabel(/Extra password/).fill(opts.password);
    if (opts.split) await page.getByLabel('Send the key separately').click();
    await page.getByRole('button', { name: 'Create secret link' }).click();
    const link = await page.getByLabel('Link', { exact: true }).inputValue();
    const key = opts.split
        ? await page.getByLabel('Key', { exact: true }).inputValue()
        : new URL(link).hash.slice(1);
    return { link, key } satisfies Made;
}

/** Opens url in a fresh browser context (the recipient), recording every request. */
async function recipient(browser: Browser, url: string) {
    const page = await (await browser.newContext()).newPage();
    const requests: Request[] = [];
    page.on('request', (r) => requests.push(r));
    await page.goto(url);
    return { page, requests };
}

const reveal = (page: Page) => page.getByRole('button', { name: 'Reveal secret' }).click();
const revealedText = (page: Page) => page.getByLabel('Secret', { exact: true });
const opens = (requests: Request[]) => requests.filter((q) => q.url().includes('/open'));

test('R2.1/R7/R1.1: text round trip, nothing sent before Reveal, no key or plaintext on the wire', async ({
    page,
    browser,
}) => {
    const sent: Request[] = [];
    page.on('request', (r) => sent.push(r));
    const made = await createSecret(page, {
        text: 'hunter2',
        password: 'pw-correct-horse',
        expiry: '1 hour',
    });
    expect(made.link).toContain('/s/');

    const r = await recipient(browser, made.link);
    await expect(r.page.getByRole('button', { name: 'Reveal secret' })).toBeVisible();
    await r.page.waitForLoadState('networkidle');
    expect(r.requests.filter((q) => q.url().includes('/open'))).toHaveLength(0); // R7

    await r.page.getByLabel('Password').fill('pw-correct-horse');
    await reveal(r.page);
    await expect(revealedText(r.page)).toHaveValue('hunter2');
    expect(r.page.url()).not.toContain('#'); // key dropped from the address bar

    // R1.1: no request URL (fragments are never sent) or body carries K, the password or the plaintext.
    const k = Buffer.from(made.key, 'base64url').subarray(1);
    const forbidden = [
        made.key,
        k.toString('base64url'),
        k.toString('base64').replace(/=+$/, ''),
        k.toString('hex'),
        'pw-correct-horse',
        'hunter2',
    ];
    for (const q of [...sent, ...r.requests]) {
        const wire = [
            q.url().split('#')[0],
            q.postData() ?? '',
            JSON.stringify(await q.allHeaders()),
        ].join('\n');
        for (const f of forbidden) expect(wire, `${q.method()} ${q.url()}`).not.toContain(f);
    }
});

test('R3.1: a one-time secret opens once', async ({ page, browser }) => {
    const made = await createSecret(page, { text: 'only once' });
    const first = await recipient(browser, made.link);
    await reveal(first.page);
    await expect(revealedText(first.page)).toHaveValue('only once');

    const second = await recipient(browser, made.link);
    await reveal(second.page);
    await expect(
        second.page.getByText("This secret doesn't exist, was already viewed, or has expired."),
    ).toBeVisible();
});

test('R5.1/R5.2: a wrong password can be retried', async ({ page, browser }) => {
    const made = await createSecret(page, { text: 'behind a password', password: 'right one' });
    const r = await recipient(browser, made.link);
    // Password managers must not offer to save the key or password.
    await expect(page.locator('input[type=password]')).toHaveCount(0);
    await expect(r.page.locator('input[type=password]')).toHaveCount(0);
    const masking = await r.page
        .getByLabel('Password')
        .evaluate((el) => getComputedStyle(el).getPropertyValue('-webkit-text-security'));
    expect(masking).toBe('disc'); // the replacement for type=password still hides what is typed
    await reveal(r.page);
    await expect(r.page.getByText('Enter the password.')).toBeVisible();
    await r.page.getByLabel('Password').fill('wrong one');
    await reveal(r.page);
    await expect(r.page.getByText(/^Wrong password\./)).toBeVisible();
    await r.page.getByLabel('Password').fill('right one');
    await reveal(r.page);
    await expect(revealedText(r.page)).toHaveValue('behind a password');
});

test('R6.1: split link and key', async ({ page, browser }) => {
    const made = await createSecret(page, { text: 'split secret', split: true });
    expect(made.link).not.toContain('#');
    expect(made.key).toHaveLength(44);

    const r = await recipient(browser, made.link);
    const other = (await createSecret(page, { text: 'other' })).key;
    await r.page.getByLabel('Key', { exact: true }).fill(other);
    await reveal(r.page);
    await expect(r.page.getByText('Wrong key. Check that you pasted the right one.')).toBeVisible();
    await r.page.getByLabel('Key', { exact: true }).fill(made.key);
    await reveal(r.page);
    await expect(revealedText(r.page)).toHaveValue('split secret');
});

test('R5.2: the 10th wrong password deletes the secret', async ({ page, browser }) => {
    test.slow();
    const made = await createSecret(page, { text: 'guess me', password: 'right one' });
    const r = await recipient(browser, made.link);
    for (let i = 0; i < 10; i++) {
        await r.page.getByLabel('Password').fill(`wrong ${i}`);
        await reveal(r.page);
        await expect(r.page.getByText(/^Wrong password\./)).toBeVisible();
        await expect(r.page.getByRole('button', { name: 'Reveal secret' })).toBeEnabled();
    }
    await r.page.getByLabel('Password').fill('right one');
    await reveal(r.page);
    await expect(
        r.page.getByText("This secret doesn't exist, was already viewed, or has expired."),
    ).toBeVisible();
});

test('R6.1/R7: split key with a password; nothing sent until both are given', async ({
    page,
    browser,
}) => {
    const made = await createSecret(page, {
        text: 'split and locked',
        split: true,
        password: 'pw',
    });
    const r = await recipient(browser, made.link);
    await r.page.getByLabel('Key', { exact: true }).fill(made.key);
    await reveal(r.page);
    await expect(r.page.getByLabel('Password')).toBeVisible();
    expect(opens(r.requests)).toHaveLength(0);
    await r.page.getByLabel('Password').fill('pw');
    await reveal(r.page);
    await expect(revealedText(r.page)).toHaveValue('split and locked');
});

test('a damaged link or wrong key in the link is explained', async ({ page, browser }) => {
    const bad = await recipient(browser, '/s/AAAAAAAAAAAAAAAAAAAAAA#not-a-key');
    await expect(
        bad.page.getByText('This link is incomplete or damaged.', { exact: false }),
    ).toBeVisible();
    expect(opens(bad.requests)).toHaveLength(0);

    const made = await createSecret(page, { text: 'mine' });
    const other = await createSecret(page, { text: 'other' });
    const mixed = made.link.split('#')[0] + '#' + other.key;
    const r = await recipient(browser, mixed);
    await reveal(r.page);
    await expect(
        r.page.getByText("This link's key doesn't match the secret.", { exact: false }),
    ).toBeVisible();
});

test('a secret sealed by the Go implementation opens through the browser Argon2 worker', async ({
    page,
    request,
}) => {
    const kv = vectors.keys.find(
        (k: { password: string }) => k.password !== '' && /[^ -~]/.test(k.password),
    );
    const mv = vectors.meta.find((m: { key_string: string }) => m.key_string === kv.key_string);
    const res = await request.post('/api/secrets', {
        data: {
            expires_in: 3600,
            meta: hexToB64(mv.envelope_hex),
            verifier: hexToB64(kv.verifier_hex),
            key_verifier: hexToB64(kv.key_verifier_hex),
        },
    });
    expect(res.status()).toBe(201);
    const { id } = await res.json();
    await page.goto(`/s/${id}#${kv.key_string}`);
    await page.getByLabel('Password').fill(kv.password.normalize('NFD')); // the client must normalise to NFC
    await reveal(page);
    await expect(revealedText(page)).toHaveValue(JSON.parse(mv.plaintext).text);
});

test('create validates length and custom expiry before sending', async ({ page }) => {
    const sent: Request[] = [];
    page.on('request', (r) => sent.push(r));
    await page.goto('/');
    await page.getByLabel('Secret', { exact: true }).fill('x'.repeat(70_000));
    await page.getByRole('button', { name: 'Create secret link' }).click();
    await expect(page.getByText('This secret is too long.')).toBeVisible();

    await page.getByLabel('Secret', { exact: true }).fill('custom expiry');
    await page.getByLabel('Expires after').first().click();
    await page.getByRole('menuitemradio', { name: 'Custom' }).click();
    await page.getByLabel('Amount').fill('31');
    await page.getByRole('button', { name: 'Create secret link' }).click();
    await expect(page.getByText('Choose between 1 minute and 30 days.')).toBeVisible();
    expect(sent.filter((q) => q.method() === 'POST')).toHaveLength(0);

    await page.getByLabel('Amount').fill('2');
    await page.getByRole('button', { name: 'Create secret link' }).click();
    await expect(page.getByLabel('Link', { exact: true })).toBeVisible();
});

/** The creator's private status link from the Created page. */
const statusLink = (page: Page) => page.getByLabel(/Private status link/).inputValue();

test('R9.1: the status page shows when a secret was opened; the token never leaves the fragment', async ({
    page,
    browser,
}) => {
    const sent: Request[] = [];
    page.on('request', (r) => sent.push(r));
    const made = await createSecret(page, { text: 'watch me' });
    const status = await statusLink(page);
    expect(status).toMatch(/\/status\/[A-Za-z0-9_-]+#[A-Za-z0-9_-]{43}$/);
    const token = new URL(status).hash.slice(1);

    await page.goto(status);
    await expect(page.getByText('Not opened yet')).toBeVisible();
    await expect(page.getByText('Opened', { exact: true })).toHaveCount(0);
    expect(page.url()).toBe(status); // the token stays, so the page can be bookmarked

    const r = await recipient(browser, made.link);
    await reveal(r.page);
    await expect(revealedText(r.page)).toHaveValue('watch me');

    await page.getByRole('button', { name: 'Refresh' }).click();
    await expect(page.getByText('Opened', { exact: true })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Burn secret' })).toHaveCount(0);

    const statusCalls = sent.filter((q) => q.url().includes('/status'));
    expect(statusCalls.length).toBeGreaterThan(0);
    for (const q of sent) expect(q.url().split('#')[0], q.url()).not.toContain(token);
    for (const q of statusCalls.filter((c) => c.url().includes('/api/'))) {
        expect(await q.headerValue('x-status-token')).toBe(token);
    }
});

test('R9.2: burning a secret stops it from opening', async ({ page, browser }) => {
    const made = await createSecret(page, { text: 'burn me' });
    await page.goto(await statusLink(page));
    await page.getByRole('button', { name: 'Burn secret' }).click();
    await expect(page.getByText(/Nobody will be able to open it/)).toBeVisible();
    await page.getByRole('button', { name: 'Cancel' }).click();
    await expect(page.getByText('Not opened yet')).toBeVisible();

    await page.getByRole('button', { name: 'Burn secret' }).click();
    await page.getByRole('button', { name: 'Burn it' }).click();
    await expect(page.getByText('Burned', { exact: true })).toBeVisible();
    await expect(page.getByText('You burned this secret.')).toBeVisible();

    const r = await recipient(browser, made.link);
    await reveal(r.page);
    await expect(
        r.page.getByText("This secret doesn't exist, was already viewed, or has expired."),
    ).toBeVisible();
});

test('R9.3: a status link with a wrong token shows nothing about the secret', async ({ page }) => {
    await createSecret(page, { text: 'private' });
    const status = await statusLink(page);
    await page.goto(status.replace(/#.*/, '#' + 'A'.repeat(43)));
    await expect(page.getByText(/This status link isn't valid/)).toBeVisible();
    await page.goto(status.replace(/#.*/, ''));
    await expect(page.getByText(/This status link isn't valid/)).toBeVisible();
});

test('the status page shows wrong password attempts', async ({ page, browser }) => {
    const made = await createSecret(page, { text: 'guarded', password: 'right one' });
    const status = await statusLink(page);
    const r = await recipient(browser, made.link);
    await reveal(r.page);
    await r.page.getByLabel('Password').fill('wrong one');
    await reveal(r.page);
    await expect(r.page.getByText(/^Wrong password\./)).toBeVisible();
    await page.goto(status);
    await expect(page.getByText('1 of 10')).toBeVisible();
});

test('the status page refreshes when the tab becomes visible', async ({ page, browser }) => {
    const made = await createSecret(page, { text: 'focus me' });
    await page.goto(await statusLink(page));
    await expect(page.getByText('Not opened yet')).toBeVisible();
    const r = await recipient(browser, made.link);
    await reveal(r.page);
    await expect(revealedText(r.page)).toHaveValue('focus me');
    await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
    await expect(page.getByText('Opened', { exact: true })).toBeVisible();
});

test('a slow status response from before a burn does not overwrite it', async ({ page }) => {
    await createSecret(page, { text: 'race me' });
    await page.goto(await statusLink(page));
    await expect(page.getByText('Not opened yet')).toBeVisible();

    // The next status read is answered now (secret available) but delivered late.
    let delayed: Promise<void> | undefined;
    await page.route('**/api/secrets/*/status', async (route) => {
        if (delayed) return route.continue();
        const response = await route.fetch();
        delayed = new Promise((done) => setTimeout(done, 1500)).then(() =>
            route.fulfill({ response }),
        );
        await delayed;
    });
    await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
    await expect.poll(() => delayed !== undefined).toBe(true);

    await page.getByRole('button', { name: 'Burn secret' }).click();
    await page.getByRole('button', { name: 'Burn it' }).click();
    await expect(page.getByText('Burned', { exact: true })).toBeVisible();
    await delayed;
    await page.waitForTimeout(200);
    await expect(page.getByText('Burned', { exact: true })).toBeVisible();
});
