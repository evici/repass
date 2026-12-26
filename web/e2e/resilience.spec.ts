import type { Page, Route } from '@playwright/test';
import { expect, test } from './fixtures.ts';

const becomeVisible = (page: Page) =>
    page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));

const refresh = (page: Page) => page.getByRole('button', { name: 'Refresh' });

/** Creates a text secret; returns its share and status links. */
async function createSecret(page: Page, text = 'synthetic') {
    await page.goto('/');
    await page.getByLabel('Secret', { exact: true }).fill(text);
    await page.getByRole('button', { name: 'Create secret link' }).click();
    return {
        link: await page.getByLabel('Link', { exact: true }).inputValue(),
        status: await page.getByLabel(/Private status link/).inputValue(),
    };
}

async function createRequest(page: Page, label = 'synthetic label') {
    await page.goto('/r/new');
    await page.getByLabel('What do you need? (optional)').fill(label);
    await page.getByRole('button', { name: 'Create request' }).click();
    return {
        respond: await page.getByLabel('Link for the sender').inputValue(),
        inbox: await page.getByLabel('Your inbox link').inputValue(),
    };
}

async function answer(page: Page, link: string, text = 'synthetic answer') {
    await page.goto(link);
    await page.getByLabel('Secret', { exact: true }).fill(text);
    await page.getByRole('button', { name: 'Send secret' }).click();
    await expect(page.getByText(/^Sent\./)).toBeVisible();
}

/**
 * Holds the response to the next request for url. captured() waits until the
 * server has answered it and returns that answer; release() delivers it and
 * waits until the page has read and processed it.
 */
async function holdNext(page: Page, url: string) {
    let requested = false;
    let answered!: (answer: { state?: string }) => void;
    const answer = new Promise<{ state?: string }>((r) => (answered = r));
    let release = () => {};
    const released = new Promise<void>((r) => (release = r));
    await page.route(url, async (route: Route) => {
        if (requested) return route.fallback();
        requested = true;
        const response = await route.fetch();
        answered(await response.json());
        await released;
        await route.fulfill({ response, headers: { ...response.headers(), 'x-held': '1' } });
    });
    return {
        captured: () => answer,
        release: async () => {
            await page.evaluate(() => {
                // The inbox and respond pages decrypt the label before they use the answer.
                let decrypting = 0;
                const subtle = SubtleCrypto.prototype as unknown as Record<
                    string,
                    (...args: unknown[]) => Promise<unknown>
                >;
                for (const method of ['importKey', 'exportKey', 'deriveBits', 'decrypt']) {
                    const original = subtle[method];
                    subtle[method] = async function (...args) {
                        decrypting++;
                        try {
                            return await original.apply(this, args);
                        } finally {
                            decrypting--;
                        }
                    };
                }
                const processed = async () => {
                    // A new task: by then the page has started its next step, if there is one.
                    do await new Promise((r) => setTimeout(r));
                    while (decrypting > 0);
                    await new Promise(requestAnimationFrame);
                    document.documentElement.dataset.heldProcessed = '1';
                };
                const read = Response.prototype.text;
                Response.prototype.text = async function () {
                    const body = await read.call(this);
                    if (this.headers.has('x-held')) processed();
                    return body;
                };
            });
            release();
            await expect(page.locator('html')).toHaveAttribute('data-held-processed', '1');
        },
    };
}

/** Serves the config with this login; change what it returns to change the account. */
async function mockLogin(page: Page, login: () => { user: string | null; required?: boolean }) {
    await page.route('/api/config', async (route) => {
        const response = await route.fetch();
        const { user, required = false } = login();
        const auth = { required, login: true, user, notify: user !== null };
        await route.fulfill({ response, json: { ...(await response.json()), auth } });
    });
}

const forms = [
    { path: '/', field: 'Secret', api: '/api/secrets', submit: 'Create secret link' },
    {
        path: '/r/new',
        field: 'What do you need? (optional)',
        api: '/api/requests',
        submit: 'Create request',
    },
];
const emailMe = (page: Page) => page.getByRole('switch', { name: /^Email me/ });

for (const { path, field, api, submit } of forms) {
    const created = (page: Page) => page.locator('input[readonly]').first();

    /** Opens the form as a@example.com with the field filled and email asked for. */
    async function optIn(page: Page) {
        await page.goto(path);
        await page.getByLabel(field, { exact: true }).fill('synthetic');
        if (path === '/') await page.locator('summary').click();
        await emailMe(page).click();
        await expect(emailMe(page)).toBeChecked();
    }
    function posts(page: Page) {
        const bodies: Record<string, unknown>[] = [];
        page.on('request', (r) => {
            if (r.method() === 'POST' && new URL(r.url()).pathname === api)
                bodies.push(r.postDataJSON());
        });
        return bodies;
    }

    test(`${path}: asking for email does not carry over to another account`, async ({ page }) => {
        let user: string | null = 'a@example.com';
        await mockLogin(page, () => ({ user }));
        const bodies = posts(page);
        for (const via of [['b'], [null, 'b'], [null, 'a']]) {
            user = 'a@example.com';
            await optIn(page);
            for (const next of via) {
                user = next && `${next}@example.com`;
                await becomeVisible(page);
                await expect(
                    user
                        ? page.getByText(`Signed in as ${user}`)
                        : page.getByRole('link', { name: 'Log in' }),
                ).toBeVisible();
            }
            await expect(emailMe(page)).not.toBeChecked();
            await page.getByRole('button', { name: submit }).click();
            await expect(created(page)).toBeVisible();
        }
        expect(bodies).toHaveLength(3);
        for (const body of bodies) expect(body).not.toHaveProperty('notify');
    });

    test(`${path}: a submit waits for the account check under way`, async ({ page }) => {
        let user = 'a@example.com';
        let release = () => {};
        let held: Promise<void> | undefined;
        await mockLogin(page, () => ({ user }));
        await page.route('/api/config', async (route) => {
            await held;
            await route.fallback();
        });
        const bodies = posts(page);
        await optIn(page);
        held = new Promise((r) => (release = r));
        user = 'b@example.com';
        await becomeVisible(page);
        await page.getByRole('button', { name: submit }).click();
        await expect(page.getByRole('button', { name: /…$/ })).toBeDisabled();
        expect(bodies).toHaveLength(0);
        release();
        await expect(page.getByRole('alert')).toHaveText(/account has changed/);
        await expect(emailMe(page)).not.toBeChecked();
        await expect(page.getByLabel(field, { exact: true })).toHaveValue('synthetic');
        expect(bodies).toHaveLength(0);

        await page.getByRole('button', { name: submit }).click();
        await expect(created(page)).toBeVisible();
        expect(bodies).toHaveLength(1);
        expect(bodies[0]).not.toHaveProperty('notify');
    });

    test(`${path}: the account is checked again once the content is encrypted`, async ({
        page,
    }) => {
        let user = 'a@example.com';
        await mockLogin(page, () => ({ user }));
        const bodies = posts(page);
        /** Submits, and runs during() while the encryption is held. */
        const submitDuring = async (during: () => Promise<void>) => {
            await page.evaluate(() => {
                const subtle = SubtleCrypto.prototype;
                const encrypt = subtle.encrypt;
                const root = document.documentElement;
                subtle.encrypt = async function (...args) {
                    subtle.encrypt = encrypt;
                    root.dataset.encrypting = '1';
                    await new Promise((r) => root.addEventListener('go-on', r, { once: true }));
                    delete root.dataset.encrypting;
                    return encrypt.apply(this, args);
                };
            });
            await page.getByRole('button', { name: submit }).click();
            await expect(page.locator('html')).toHaveAttribute('data-encrypting', '1');
            await during();
            await page.locator('html').dispatchEvent('go-on');
        };
        const become = async (next: string) => {
            user = next;
            await becomeVisible(page);
            await expect(page.getByText(`Signed in as ${user}`)).toBeVisible();
        };

        await optIn(page);
        await submitDuring(async () => {
            await become('b@example.com');
            await become('a@example.com');
        });
        await expect(page.getByRole('alert')).toHaveText(/account has changed/);
        await expect(emailMe(page)).not.toBeChecked();
        await expect(page.getByLabel(field, { exact: true })).toHaveValue('synthetic');
        expect(bodies).toHaveLength(0);

        await emailMe(page).click();
        await submitDuring(async () => {
            await page.route('/api/config', (route) => route.abort());
            await becomeVisible(page);
            await expect(refresh(page)).toBeVisible();
        });
        await expect(page.getByRole('alert')).toHaveText("Couldn't reach the server. Try again.");
        expect(bodies).toHaveLength(0);
    });

    test(`${path}: an account that can't be checked is not acted on`, async ({ page }) => {
        await mockLogin(page, () => ({ user: 'a@example.com' }));
        const bodies = posts(page);
        await optIn(page);
        const offline = (route: Route) => route.abort();
        await page.route('/api/config', offline);
        await becomeVisible(page);
        await expect(page.getByRole('button', { name: 'Log out' })).toHaveCount(0);
        await page.getByRole('button', { name: submit }).click();
        await expect(page.getByRole('alert')).toHaveText("Couldn't reach the server. Try again.");
        await expect(page.getByLabel(field, { exact: true })).toHaveValue('synthetic');
        expect(bodies).toHaveLength(0);

        await page.unroute('/api/config', offline);
        await page.getByRole('button', { name: submit }).click();
        await expect(created(page)).toBeVisible();
        expect(bodies.map((b) => b.notify)).toEqual([true]); // still the same account
    });
}

test('the header acts only on an account it has checked, and can check again', async ({ page }) => {
    let user = 'a@example.com';
    let release = () => {};
    let held: Promise<void> | undefined;
    await mockLogin(page, () => ({ user }));
    await page.route('/api/config', async (route) => {
        await held;
        await route.fallback();
    });
    await page.goto('/');
    const logOut = page.getByRole('button', { name: 'Log out' });
    await expect(logOut).toBeEnabled();
    held = new Promise((r) => (release = r));
    await becomeVisible(page);
    await expect(logOut).toBeDisabled();
    release();
    await expect(logOut).toBeEnabled();

    const offline = (route: Route) => route.abort();
    await page.route('/api/config', offline);
    await becomeVisible(page);
    await expect(refresh(page)).toBeVisible();
    await expect(logOut).toHaveCount(0);
    await expect(page.getByText('Signed in as')).toHaveCount(0);
    user = 'b@example.com';
    await page.unroute('/api/config', offline);
    await refresh(page).click();
    await expect(page.getByText('Signed in as b@example.com')).toBeVisible();
    await expect(logOut).toBeEnabled();
});

test('a late request read does not bring the form back after sending', async ({ page }) => {
    const { respond } = await createRequest(page);
    const slow = await holdNext(page, '**/api/requests/*');
    const offline = (route: Route) => route.abort();
    await page.route('/api/config', offline);
    await page.goto(respond);
    expect((await slow.captured()).state).toBe('open');
    await page.unroute('/api/config', offline);
    await refresh(page).click();
    await page.getByLabel('Secret', { exact: true }).fill('synthetic answer');
    await page.getByRole('button', { name: 'Send secret' }).click();
    await expect(page.getByText(/^Sent\./)).toBeVisible();
    await slow.release();
    await expect(page.getByText(/^Sent\./)).toBeVisible();
    await expect(page.getByRole('button', { name: 'Send secret' })).toHaveCount(0);
});

test('an expired answer upload keeps the form while the request is open', async ({ page }) => {
    const { respond, inbox } = await createRequest(page);
    await page.goto(respond);
    await page.getByLabel('Secret', { exact: true }).fill('synthetic note');
    await page.locator('input[type=file]').setInputFiles({
        name: 'synthetic.txt',
        mimeType: 'text/plain',
        buffer: Buffer.from('synthetic file'),
    });
    const expired = (route: Route) => route.fulfill({ status: 404, json: { error: 'not_found' } });
    await page.route('**/api/secrets/*/file/*', expired);
    await page.getByRole('button', { name: 'Send secret' }).click();
    await expect(page.getByRole('alert')).toHaveText(/^The upload expired/);
    await expect(page.locator('#secret')).toHaveValue('synthetic note');
    await expect(page.getByText('synthetic.txt')).toBeVisible();

    // The same 404 once the request really is gone.
    const other = await page.context().newPage();
    await other.goto(inbox);
    await other.getByRole('button', { name: 'Burn request' }).click();
    await page.route('**/api/requests/*/response', async (route) => {
        const response = await route.fetch(); // accepted, then burned before the upload
        await other.getByRole('button', { name: 'Burn it' }).click();
        await expect(other.getByText('Burned', { exact: true })).toBeVisible();
        await route.fulfill({ response });
    });
    await page.getByRole('button', { name: 'Send secret' }).click();
    await expect(page.getByText(/^This request doesn't exist/)).toBeVisible();
});

for (const kind of ['secret', 'request'] as const) {
    const privateLink = async (page: Page) =>
        kind === 'secret' ? (await createSecret(page)).status : (await createRequest(page)).inbox;
    const burn = (page: Page) => page.getByRole('button', { name: `Burn ${kind}` });
    const confirm = (page: Page) => page.getByRole('button', { name: 'Burn it' });

    test(`a burned ${kind} whose new state can't be read offers no stale actions`, async ({
        page,
    }) => {
        const link = await privateLink(page);
        const used = async (route: Route) => {
            if (route.request().resourceType() !== 'fetch') return route.fallback();
            const response = await route.fetch();
            const status = await response.json();
            const activity = { one_time: false, open_count: 2, failed_attempts: 1 };
            await route.fulfill({
                response,
                json: { ...status, ...(kind === 'secret' && activity) },
            });
        };
        await page.route('**/status', used);
        await page.goto(link);
        const activity = page.getByText(
            /^(First opened|Times opened|Wrong passwords|Answer received|Answer opened)$/,
        );
        await expect(activity).toHaveCount(kind === 'secret' ? 3 : 2);
        await page.unroute('**/status', used);
        await burn(page).click();
        const offline = (route: Route) =>
            route.request().resourceType() === 'fetch' ? route.abort() : route.fallback();
        await page.route('**/status', offline);
        await confirm(page).click();
        await expect(page.getByRole('alert')).toHaveText(/^The burn request went through/);
        await expect(burn(page)).toHaveCount(0);
        await expect(confirm(page)).toHaveCount(0);
        await expect(page.getByText(/^(Not opened yet|Waiting for an answer)$/)).toHaveCount(0);
        await expect(activity).toHaveCount(0);
        await expect(page.getByText('Expires', { exact: true })).toBeVisible(); // can't change

        await page.unroute('**/status', offline);
        await refresh(page).click();
        await expect(page.getByText('Burned', { exact: true })).toBeVisible();
        await expect(activity).not.toHaveCount(0);
        await expect(page.getByRole('alert')).toHaveCount(0);

        // A later failure has nothing to do with the burn.
        await page.route('**/status', offline);
        await refresh(page).click();
        await expect(page.getByRole('alert')).toHaveText("Couldn't reach the server. Try again.");
    });

    test(`a ${kind} burned elsewhere closes the burn confirmation`, async ({ page }) => {
        const link = await privateLink(page);
        await page.goto(link);
        await burn(page).click();
        await expect(confirm(page)).toBeVisible();
        const other = await page.context().newPage();
        await other.goto(link);
        await burn(other).click();
        await confirm(other).click();
        await expect(other.getByText('Burned', { exact: true })).toBeVisible();
        await becomeVisible(page);
        await expect(page.getByText('Burned', { exact: true })).toBeVisible();
        await expect(confirm(page)).toHaveCount(0);
        await expect(page.getByRole('alert')).toHaveCount(0);
    });
}

test('every page asks for the config once', async ({ page }) => {
    const { respond, inbox } = await createRequest(page);
    const { link, status } = await createSecret(page);
    for (const url of ['/', '/r/new', respond, inbox, link, status]) {
        let configs = 0;
        const count = (r: { url(): string }) => {
            if (new URL(r.url()).pathname === '/api/config') configs++;
        };
        page.on('request', count);
        await page.goto('about:blank');
        await page.goto(url);
        await expect(page.getByRole('link', { name: 'Log in' })).toBeVisible();
        await page.waitForLoadState('networkidle');
        page.off('request', count);
        expect(configs, new URL(url, 'http://x').pathname).toBe(1);
    }
});

test('a create page whose config failed to load recovers on Refresh, with login', async ({
    page,
}) => {
    for (const path of ['/', '/r/new']) {
        await page.route('/api/config', (route) => route.abort());
        await page.goto(path);
        await expect(page.getByRole('alert')).toHaveText("Couldn't reach the server. Try again.");
        await page.unroute('/api/config');
        await refresh(page).focus();
        await page.keyboard.press('Enter');
        await expect(page.getByRole('button', { name: /^Create/ })).toBeVisible();
        await expect(page.getByRole('link', { name: 'Log in' })).toBeVisible();
    }
});

test('signing out in another tab updates this one without discarding typed text', async ({
    page,
}) => {
    let user: string | null = 'user@example.com';
    await page.route('/api/config', async (route) => {
        const res = await route.fetch();
        const cfg = await res.json();
        cfg.auth = { required: true, login: true, user, notify: false };
        await route.fulfill({ response: res, json: cfg });
    });
    await page.goto('/');
    await page.getByLabel('Secret', { exact: true }).fill('half-written');
    user = null;
    await becomeVisible(page);
    await expect(page.getByRole('link', { name: 'Log in' })).toBeVisible();
    await expect(page.getByText('Signed in as')).toHaveCount(0);
    await expect(page.getByLabel('Secret', { exact: true })).toHaveValue('half-written');
});

test('the status and inbox pages recover from a failed first read', async ({ page }) => {
    const { status } = await createSecret(page);
    const { inbox } = await createRequest(page);
    for (const [url, shown] of [
        [status, 'Not opened yet'],
        [inbox, 'Waiting for an answer'],
    ]) {
        await page.route('**/status', (route) =>
            route.request().resourceType() === 'fetch' ? route.abort() : route.fallback(),
        );
        await page.goto(url);
        await expect(page.getByRole('alert')).toHaveText("Couldn't reach the server. Try again.");
        await page.unroute('**/status');
        await refresh(page).click();
        await expect(page.getByText(shown)).toBeVisible();
        await expect(page.getByRole('alert')).toHaveCount(0);
    }
});

test('a slow inbox read from before a burn does not overwrite it', async ({ page }) => {
    const { inbox } = await createRequest(page);
    await page.goto(inbox);
    await expect(page.getByText('Waiting for an answer')).toBeVisible();
    const slow = await holdNext(page, '**/api/requests/*/status');
    await becomeVisible(page);
    expect((await slow.captured()).state).toBe('open'); // answered before the burn
    await page.getByRole('button', { name: 'Burn request' }).click();
    await page.getByRole('button', { name: 'Burn it' }).click();
    await expect(page.getByText('Burned', { exact: true })).toBeVisible();
    await slow.release();
    await expect(page.getByText('Burned', { exact: true })).toBeVisible();
});

test('a read overtaken right after a burn is not reported as a failure', async ({ page }) => {
    const { status } = await createSecret(page);
    await page.goto(status);
    await page.getByRole('button', { name: 'Burn secret' }).click();
    const burns: string[] = [];
    page.on('request', (r) => r.method() === 'DELETE' && burns.push(r.url()));
    const slow = await holdNext(page, '**/api/secrets/*/status');
    await page.getByRole('button', { name: 'Burn it' }).click();
    expect((await slow.captured()).state).toBe('burned'); // read after the burn
    await becomeVisible(page);
    await expect(page.getByText('Burned', { exact: true })).toBeVisible();
    await slow.release();
    await expect(page.getByText('Burned', { exact: true })).toBeVisible();
    await expect(page.getByRole('alert')).toHaveCount(0);
    expect(burns).toHaveLength(1);
});

test('an opened answer stays on screen when a later read fails', async ({ page }) => {
    const { respond, inbox } = await createRequest(page);
    await answer(page, respond);
    await page.goto(inbox);
    await page.getByRole('button', { name: 'Open answer' }).click();
    const text = page.getByLabel('Secret', { exact: true });
    await expect(text).toHaveValue('synthetic answer');
    await expect(page.getByText(/can't be opened again/)).toBeVisible();
    await expect(page.getByText('Opened', { exact: true })).toBeVisible();
    await page.route('**/api/requests/*/status', (route) =>
        route.fulfill({ status: 404, json: { error: 'not_found' } }),
    );
    await becomeVisible(page);
    await expect(page.getByText('Inbox not available')).toBeVisible();
    await expect(text).toHaveValue('synthetic answer');
});

test('an open whose response is unusable is sent once and explained', async ({ page }) => {
    const { link } = await createSecret(page);
    const { respond, inbox } = await createRequest(page);
    await answer(page, respond);
    let opens = 0;
    await page.route('**/open', async (route) => {
        opens++;
        const response = await route.fetch();
        await route.fulfill({ response, body: '{"meta":' });
    });
    await page.goto(link);
    await page.getByRole('button', { name: 'Reveal secret' }).click();
    await expect(page.getByText(/may now be deleted/)).toBeVisible();
    expect(opens).toBe(1);

    await page.goto(inbox);
    await page.getByRole('button', { name: 'Open answer' }).click();
    await expect(page.getByText(/may now be deleted/)).toBeVisible();
    await expect(page.getByText('Opened', { exact: true })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Open answer' })).toHaveCount(0);
    expect(opens).toBe(2);
});

test('throttling and an unusable response are not called a connection problem', async ({
    page,
}) => {
    const { link, status } = await createSecret(page);
    const { respond } = await createRequest(page);
    await page.route('**/open', (route) =>
        route.fulfill({ status: 429, json: { error: 'rate_limited' } }),
    );
    await page.goto(link);
    await page.getByRole('button', { name: 'Reveal secret' }).click();
    await expect(page.getByRole('alert')).toHaveText(/^Too many requests\./);
    await page.unroute('**/open');
    await page.getByRole('button', { name: 'Reveal secret' }).click();
    await expect(page.getByLabel('Secret', { exact: true })).toHaveValue('synthetic');

    await page.route('**/api/secrets/*/status', (route) => route.fulfill({ body: '<html>' }));
    await page.goto(status);
    await expect(page.getByRole('alert')).toHaveText(/unexpected response/);

    await page.route('**/api/requests/*', (route) => route.fulfill({ json: {} }));
    await page.goto(respond);
    await expect(page.getByRole('alert')).toHaveText(/unexpected response/);
    await page.unroute('**/api/requests/*');
    await refresh(page).click();
    await expect(page.getByText('synthetic label')).toBeVisible();
});

for (const [locale, revealName, saveName, hint] of [
    ['en-US', 'Reveal secret', 'Save file', /within 15 minutes of opening it.*without reloading/],
    [
        'de-DE',
        'Geheimnis anzeigen',
        'Datei speichern',
        /15 Minuten nach dem Öffnen.*ohne sie neu zu laden/,
    ],
] as const) {
    test.describe(locale, () => {
        test.use({ locale });
        test('a one-time file can be saved again from the same page without the server', async ({
            page,
        }) => {
            await page.goto('/');
            await page.locator('input[type=file]').setInputFiles({
                name: 'synthetic.txt',
                mimeType: 'text/plain',
                buffer: Buffer.from('synthetic file'),
            });
            await page.locator('button[type=submit]').click();
            await page.goto(await page.locator('input[readonly]').first().inputValue());
            await page.getByRole('button', { name: revealName }).click();
            await expect(page.getByText(hint)).toBeVisible();
            await expect(page.getByText(/deleted|gelöscht/)).toHaveCount(0);

            let downloads = 0;
            page.on('request', (r) => {
                if (r.url().endsWith('/file')) downloads++;
            });
            for (let i = 0; i < 2; i++) {
                const saved = page.waitForEvent('download');
                await page.getByRole('button', { name: saveName }).click();
                expect((await saved).suggestedFilename()).toBe('synthetic.txt');
            }
            expect(downloads).toBe(1);
        });
    });
}
