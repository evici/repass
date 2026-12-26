// What the pages do when the server's state may differ from what they last saw:
// a burn without a clear outcome, and an account changed in another window.
import type { Page, Route } from '@playwright/test';
import { expect, test } from './fixtures.ts';

const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true });

async function createSecret(page: Page) {
    await page.goto('/');
    await page.getByLabel('Secret', { exact: true }).fill('synthetic');
    await button(page, 'Create secret link').click();
    return page.getByLabel(/Private status link/).inputValue();
}

/** Creates a request and answers it, so that its inbox offers to open the answer. */
async function createAnsweredRequest(page: Page) {
    await page.goto('/r/new');
    await button(page, 'Create request').click();
    const respond = await page.getByLabel('Link for the sender').inputValue();
    const inbox = await page.getByLabel('Your inbox link').inputValue();
    await page.goto(respond);
    await page.getByLabel('Secret', { exact: true }).fill('synthetic answer');
    await button(page, 'Send secret').click();
    await expect(page.getByText(/^Sent\./)).toBeVisible();
    return inbox;
}

type Failure = 'network' | '500' | 'unusable';

/** Fails every burn, after the server has done it if committed; returns the burns sent. */
async function failBurns(page: Page, kind: string, failure: Failure, committed: boolean) {
    const burns: string[] = [];
    await page.route(`**/api/${kind}s/*`, async (route) => {
        if (route.request().method() !== 'DELETE') return route.fallback();
        burns.push('DELETE');
        if (committed) expect((await route.fetch()).status()).toBe(204);
        if (failure === 'network') return route.abort();
        if (failure === 'unusable') return route.fulfill({ status: 200, body: '<html>' });
        return route.fulfill({ status: 500, json: { error: 'internal' } });
    });
    return burns;
}

const offline = (route: Route) =>
    route.request().resourceType() === 'fetch' ? route.abort() : route.fallback();

for (const kind of ['secret', 'request'] as const) {
    const open = async (page: Page) => {
        await page.goto(await (kind === 'secret' ? createSecret : createAnsweredRequest)(page));
        await expect(button(page, `Burn ${kind}`)).toBeVisible();
    };
    const burn = async (page: Page) => {
        await button(page, `Burn ${kind}`).click();
        await button(page, 'Burn it').click();
    };
    const expectNoActions = async (page: Page) => {
        for (const name of [`Burn ${kind}`, 'Burn it', 'Cancel', 'Open answer'])
            await expect(button(page, name)).toHaveCount(0);
    };

    for (const failure of ['network', '500', 'unusable'] as const) {
        test(`a ${kind} burn that was done but failed (${failure}) shows as burned`, async ({
            page,
        }) => {
            await open(page);
            const burns = await failBurns(page, kind, failure, true);
            await burn(page);
            await expect(page.getByText('Burned', { exact: true })).toBeVisible();
            await expectNoActions(page);
            await expect(page.getByRole('alert')).toHaveCount(0);
            expect(burns).toHaveLength(1);
        });
    }

    test(`a ${kind} burn of unknown outcome offers only Refresh`, async ({ page }) => {
        await open(page);
        const burns = await failBurns(page, kind, '500', true);
        await page.route('**/status', offline);
        await burn(page);
        await expect(page.getByRole('alert')).toHaveText('Status not available');
        await expectNoActions(page);
        await expect(page.getByText(/^(Not opened yet|Answered)$/)).toHaveCount(0);

        await button(page, 'Refresh').click(); // still offline
        await expect(button(page, 'Refresh')).toBeEnabled();
        await expect(page.getByRole('alert')).toHaveText('Status not available');
        await expectNoActions(page);

        await page.unroute('**/status', offline);
        await button(page, 'Refresh').click();
        await expect(page.getByText('Burned', { exact: true })).toBeVisible();
        await expect(page.getByRole('alert')).toHaveCount(0);
        expect(burns).toHaveLength(1);
    });

    test(`a ${kind} burn that was not done can be asked for again`, async ({ page }) => {
        await open(page);
        const burns = await failBurns(page, kind, 'network', false);
        await burn(page);
        await expect(page.getByRole('alert')).toHaveText("Couldn't reach the server. Try again.");
        await expect(button(page, 'Burn it')).toHaveCount(0);
        await expect(button(page, `Burn ${kind}`)).toBeEnabled();
        expect(burns).toHaveLength(1);

        await page.unroute(`**/api/${kind}s/*`);
        await burn(page);
        await expect(page.getByText('Burned', { exact: true })).toBeVisible();
        await expect(page.getByRole('alert')).toHaveCount(0);
    });
}

for (const { path, field, api, submit } of [
    { path: '/', field: 'Secret', api: '/api/secrets', submit: 'Create secret link' },
    {
        path: '/r/new',
        field: 'What do you need? (optional)',
        api: '/api/requests',
        submit: 'Create request',
    },
]) {
    test(`${path}: an account changed in another window is noticed on submit`, async ({ page }) => {
        let user = 'a@example.com';
        let configs = 0;
        await page.route('/api/config', async (route) => {
            configs++;
            const response = await route.fetch();
            const auth = { required: false, login: true, user, notify: true };
            await route.fulfill({ response, json: { ...(await response.json()), auth } });
        });
        const bodies: Record<string, unknown>[] = [];
        page.on('request', (r) => {
            if (r.method() === 'POST' && new URL(r.url()).pathname === api)
                bodies.push(r.postDataJSON());
        });
        await page.goto(path);
        await page.getByLabel(field, { exact: true }).fill('synthetic');
        if (path === '/') await page.locator('summary').click();
        const emailMe = page.getByRole('switch', { name: /^Email me/ });
        await emailMe.click();
        await expect(emailMe).toBeChecked();

        user = 'b@example.com'; // this window stays visible, so it gets no event
        await button(page, submit).click();
        await expect(page.getByRole('alert')).toHaveText(/account has changed/);
        await expect(emailMe).not.toBeChecked();
        await expect(page.getByLabel(field, { exact: true })).toHaveValue('synthetic');
        expect(bodies).toHaveLength(0);
        expect(configs).toBe(2);

        // Without email there is no account to check.
        await button(page, submit).click();
        await expect(page.locator('input[readonly]').first()).toBeVisible();
        expect(bodies).toHaveLength(1);
        expect(bodies[0]).not.toHaveProperty('notify');
        expect(configs).toBe(2);
    });
}
