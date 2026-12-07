import { createHash, randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import type { Page, Request } from '@playwright/test';
import { expect, test } from './fixtures.ts';

const sha256 = (b: Buffer) => createHash('sha256').update(b).digest('hex');

/** Creates a file secret from a fresh random file of n bytes; returns the link and the file. */
async function createFileSecret(page: Page, path: string, n: number, note = '') {
    const data = randomBytes(n);
    writeFileSync(path, data);
    await page.goto('/');
    await page.locator('input[type=file]').setInputFiles(path);
    if (note) await page.getByLabel('Note (optional)').fill(note);
    await page.getByRole('button', { name: 'Create secret link' }).click();
    const link = await page.getByLabel('Link', { exact: true }).inputValue({ timeout: 120_000 });
    return { link, data };
}

test('R8.1: a file round-trips with its name, type, and note', async ({
    page,
    browser,
    browserName,
}, info) => {
    test.setTimeout(240_000);
    // 100 MiB on Chromium; smaller elsewhere to keep runs fast, still spanning several parts.
    const n = browserName === 'chromium' ? 100 * 2 ** 20 : 9 * 2 ** 20 + 123;
    const name = 'quarterly report (final).pdf';
    const sent: Request[] = [];
    page.on('request', (r) => sent.push(r));
    const { link, data } = await createFileSecret(page, info.outputPath(name), n, 'see attached');
    const parts = sent.filter((q) => q.method() === 'PUT');
    expect(parts.length).toBe(Math.ceil(n / (64 * 65536)));

    const r = await (await browser.newContext()).newPage();
    r.on('request', (q) => sent.push(q));
    await r.goto(link);
    await r.getByRole('button', { name: 'Reveal secret' }).click();
    await expect(r.getByTestId('revealed-file-name')).toHaveText(name);
    await expect(r.getByText('application/pdf')).toBeVisible();
    await expect(r.getByLabel('Note', { exact: true })).toHaveValue('see attached');

    const [download] = await Promise.all([
        r.waitForEvent('download', { timeout: 120_000 }),
        r.getByRole('button', { name: 'Save file' }).click(),
    ]);
    // WebKitGTK (WebKit on Linux) itself replaces spaces in download names with underscores.
    const saved =
        browserName === 'webkit' && process.platform === 'linux' ? name.replaceAll(' ', '_') : name;
    expect(download.suggestedFilename()).toBe(saved);
    expect(sha256(readFileSync(await download.path()))).toBe(sha256(data));

    // R1.1 for files: the name and note never appear in a URL or JSON body.
    for (const q of sent.filter((q) => q.method() !== 'PUT')) {
        const wire = [q.url().split('#')[0], q.postData() ?? ''].join('\n');
        for (const f of [name, 'see attached'])
            expect(wire, `${q.method()} ${q.url()}`).not.toContain(f);
    }
});

test('R8.6: a tampered download fails with an error and saves nothing', async ({
    page,
    browser,
}, info) => {
    const { link } = await createFileSecret(page, info.outputPath('payload.bin'), 200 * 1024);

    const r = await (await browser.newContext()).newPage();
    await r.route('**/api/secrets/*/file', async (route) => {
        const response = await route.fetch();
        const body = Buffer.from(await response.body());
        body[8 + 65552 + 10] ^= 1; // inside the second sealed chunk
        await route.fulfill({ response, body });
    });
    const downloads: unknown[] = [];
    r.on('download', (d) => downloads.push(d));
    await r.goto(link);
    await r.getByRole('button', { name: 'Reveal secret' }).click();
    await r.getByRole('button', { name: 'Save file' }).click();
    await expect(r.getByText(/failed its integrity check/)).toBeVisible();
    expect(downloads).toHaveLength(0);
});

test('R8.5: a one-time file is gone after it is opened', async ({ page, browser }, info) => {
    const { link } = await createFileSecret(page, info.outputPath('once.txt'), 1000);
    const first = await (await browser.newContext()).newPage();
    await first.goto(link);
    await first.getByRole('button', { name: 'Reveal secret' }).click();
    await expect(first.getByTestId('revealed-file-name')).toHaveText('once.txt');
    const second = await (await browser.newContext()).newPage();
    await second.goto(link);
    await second.getByRole('button', { name: 'Reveal secret' }).click();
    await expect(
        second.getByText(/doesn't exist, was already viewed, or has expired/),
    ).toBeVisible();
});

test('the file drop shows the size limit', async ({ page }) => {
    await page.goto('/');
    await expect(page.getByText('Files up to 100 MB.')).toBeVisible();
});
