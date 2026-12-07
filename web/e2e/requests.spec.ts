import { createHash, randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import type { Browser, Page, Request } from '@playwright/test';
import { expect, test } from './fixtures.ts';

const sha256 = (b: Buffer) => createHash('sha256').update(b).digest('hex');

/** Creates a request as the requester; returns the responder and inbox links. */
async function createRequest(page: Page, label = '') {
    await page.goto('/r/new');
    if (label) await page.getByLabel('What do you need? (optional)').fill(label);
    await page.getByRole('button', { name: 'Create request' }).click();
    const respondLink = await page.getByLabel('Link for the sender').inputValue();
    const inboxLink = await page.getByLabel('Your inbox link').inputValue();
    return { respondLink, inboxLink };
}

/** Opens url in a fresh browser context, recording every request. */
async function visit(browser: Browser, url: string, sent: Request[]) {
    const page = await (await browser.newContext()).newPage();
    page.on('request', (r) => sent.push(r));
    await page.goto(url);
    return page;
}

const sendAnswer = (page: Page) => page.getByRole('button', { name: 'Send secret' }).click();

test('R10.1–R10.4: a request is answered once and read once; the server never sees its keys or label', async ({
    page,
    browser,
}) => {
    const sent: Request[] = [];
    page.on('request', (r) => sent.push(r));
    const { respondLink, inboxLink } = await createRequest(page, 'staging DB password');
    expect(respondLink).toMatch(/\/r\/[\w-]+#[\w-]{43}$/);
    expect(inboxLink).toMatch(/\/r\/[\w-]+\/inbox#[\w-]{43}\.[\w-]{43}$/);
    await expect(page.getByText(/only way to read the answer/)).toBeVisible();

    const inbox = await visit(browser, inboxLink, sent);
    await expect(inbox.getByText('staging DB password')).toBeVisible();
    await expect(inbox.getByText('Waiting for an answer')).toBeVisible();

    const responder = await visit(browser, respondLink, sent);
    const late = await visit(browser, respondLink, sent); // a second sender with the form already open
    await expect(responder.getByText('staging DB password')).toBeVisible();
    await responder.getByLabel('Secret', { exact: true }).fill('hunter2');
    await sendAnswer(responder);
    await expect(responder.getByText(/^Sent\./)).toBeVisible();

    await late.getByLabel('Secret', { exact: true }).fill('a different answer');
    await sendAnswer(late);
    await expect(late.getByText('This request has already been answered.')).toBeVisible(); // R10.2

    await inbox.getByRole('button', { name: 'Refresh' }).click();
    await expect(inbox.getByText('Answered', { exact: true })).toBeVisible();
    await inbox.getByRole('button', { name: 'Open answer' }).click();
    await expect(inbox.getByLabel('Secret', { exact: true })).toHaveValue('hunter2');

    await inbox.reload(); // R10.3: the answer was consumed
    await expect(inbox.getByText('Opened', { exact: true })).toBeVisible();
    await expect(inbox.getByRole('button', { name: 'Open answer' })).toHaveCount(0);
    await responder.reload();
    await expect(responder.getByText('This request has already been answered.')).toBeVisible();

    // R10.4 and R1.1: no URL (fragments are never sent), body, or header carries
    // req_pub, req_priv, the label, or the answer. The label is sent sealed.
    const reqPub = Buffer.from(new URL(respondLink).hash.slice(1), 'base64url');
    const reqPriv = Buffer.from(new URL(inboxLink).hash.slice(1).split('.')[0], 'base64url');
    const forbidden = [reqPub, reqPriv].flatMap((k) => [
        k.toString('base64url'),
        k.toString('base64').replace(/=+$/, ''),
        k.toString('hex'),
    ]);
    forbidden.push('staging DB password', 'hunter2', 'a different answer');
    for (const q of sent) {
        const wire = [
            q.url().split('#')[0],
            q.postData() ?? '',
            JSON.stringify(await q.allHeaders()),
        ].join('\n');
        for (const f of forbidden) expect(wire, `${q.method()} ${q.url()}`).not.toContain(f);
    }
    const created = sent.find(
        (q) => q.method() === 'POST' && new URL(q.url()).pathname === '/api/requests',
    );
    expect(created?.postDataJSON().label).toMatch(/^[\w-]{380,}$/); // sealed and padded: at least 30 + 256 bytes
});

test('R10.3: a file answer downloads intact, with its note', async ({ page, browser }, info) => {
    const { respondLink, inboxLink } = await createRequest(page);
    const data = randomBytes(70 * 1024 + 5);
    const path = info.outputPath('id_ed25519');
    writeFileSync(path, data);

    const sent: Request[] = [];
    const responder = await visit(browser, respondLink, sent);
    await responder.locator('input[type=file]').setInputFiles(path);
    await responder.getByLabel('Note (optional)').fill('the deploy key');
    await sendAnswer(responder);
    await expect(responder.getByText(/^Sent\./)).toBeVisible();

    const inbox = await visit(browser, inboxLink, sent);
    await inbox.getByRole('button', { name: 'Open answer' }).click();
    await expect(inbox.getByTestId('revealed-file-name')).toHaveText('id_ed25519');
    await expect(inbox.getByLabel('Note', { exact: true })).toHaveValue('the deploy key');
    const [download] = await Promise.all([
        inbox.waitForEvent('download'),
        inbox.getByRole('button', { name: 'Save file' }).click(),
    ]);
    expect(download.suggestedFilename()).toBe('id_ed25519');
    expect(sha256(readFileSync(await download.path()))).toBe(sha256(data));
});

test('R10.5: a burned request no longer accepts answers', async ({ page, browser }) => {
    const { respondLink, inboxLink } = await createRequest(page, 'API key');
    const sent: Request[] = [];
    const responder = await visit(browser, respondLink, sent);
    await expect(responder.getByText('API key')).toBeVisible();

    const inbox = await visit(browser, inboxLink, sent);
    await inbox.getByRole('button', { name: 'Burn request' }).click();
    await inbox.getByRole('button', { name: 'Burn it' }).click();
    await expect(inbox.getByText('Burned', { exact: true })).toBeVisible();

    await responder.getByLabel('Secret', { exact: true }).fill('too late');
    await sendAnswer(responder);
    await expect(
        responder.getByText("This request doesn't exist, was burned, or has expired."),
    ).toBeVisible();
});

test('the request expiry menu announces its value and changes it', async ({ page }) => {
    await page.goto('/r/new');
    await page.getByRole('button', { name: 'Expires after 1 day' }).click();
    await expect(page.getByRole('menu')).toHaveAccessibleName(/./);
    await page.getByRole('menuitemradio', { name: '1 hour' }).click();
    await expect(page.getByRole('button', { name: 'Expires after 1 hour' })).toBeVisible();
    const posted = page.waitForRequest(
        (r) => r.method() === 'POST' && r.url().endsWith('/api/requests'),
    );
    await page.getByRole('button', { name: 'Create request' }).click();
    expect((await posted).postDataJSON().expires_in).toBe(3600);
});

test('the respond page shows the file size limit', async ({ page, browser }) => {
    const { respondLink } = await createRequest(page);
    const responder = await visit(browser, respondLink, []);
    await expect(responder.getByText('Files up to 100 MB.')).toBeVisible();
});
