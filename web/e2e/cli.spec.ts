import { execFileSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { expect, test } from './fixtures.ts';

// R15.3: the CLI (bin/repass, built by make build) and the web UI open each other's secrets.
const cli = (baseURL: string, args: string[], input = '') =>
    execFileSync('../bin/repass', args, {
        env: { ...process.env, REPASS_URL: baseURL },
        input,
        encoding: 'utf8',
    });

const sha256 = (b: Buffer) => createHash('sha256').update(b).digest('hex');

test('R15.3: text sent with the CLI opens in the browser', async ({ page, baseURL }) => {
    const link = cli(baseURL!, ['send'], 'from the terminal').trim();
    await page.goto(link);
    await page.getByRole('button', { name: 'Reveal secret' }).click();
    await expect(page.getByLabel('Secret', { exact: true })).toHaveValue('from the terminal');
});

test('R15.3: a secret made in the browser opens with the CLI', async ({ page, baseURL }) => {
    await page.goto('/');
    await page.getByLabel('Secret', { exact: true }).fill('from the browser ✓');
    await page.getByRole('button', { name: 'Create secret link' }).click();
    const link = await page.getByLabel('Link', { exact: true }).inputValue();
    expect(cli(baseURL!, ['get', link])).toBe('from the browser ✓');
});

test('R15.3: a file sent with the CLI downloads intact in the browser', async ({
    page,
    baseURL,
}, info) => {
    const data = randomBytes(300 * 1024 + 7);
    const path = info.outputPath('backup.tar.gz');
    writeFileSync(path, data);
    const link = cli(baseURL!, ['send', path]).trim();
    await page.goto(link);
    await page.getByRole('button', { name: 'Reveal secret' }).click();
    await expect(page.getByTestId('revealed-file-name')).toHaveText('backup.tar.gz');
    const [download] = await Promise.all([
        page.waitForEvent('download'),
        page.getByRole('button', { name: 'Save file' }).click(),
    ]);
    expect(sha256(readFileSync(await download.path()))).toBe(sha256(data));
});

test('R15.3: a file sent from the browser saves intact with the CLI', async ({
    page,
    baseURL,
}, info) => {
    const data = randomBytes(200 * 1024 + 3);
    const path = info.outputPath('upload.bin');
    writeFileSync(path, data);
    await page.goto('/');
    await page.locator('input[type=file]').setInputFiles(path);
    await page.getByRole('button', { name: 'Create secret link' }).click();
    const link = await page.getByLabel('Link', { exact: true }).inputValue();
    const out = info.outputPath('saved.bin');
    cli(baseURL!, ['get', '-o', out, link]);
    expect(sha256(readFileSync(out))).toBe(sha256(data));
});
