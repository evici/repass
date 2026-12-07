import { defineConfig, devices } from '@playwright/test';

// Runs against the built server binary (make build) on a fresh data dir.
const port = Number(process.env.E2E_PORT ?? 18765);
const idpPort = port + 1; // mock OIDC provider
// E2E_BROWSERS=chromium,webkit limits the run (Playwright's Firefox does not start on macOS 27; CI covers it).
const only = process.env.E2E_BROWSERS?.split(',');

export default defineConfig({
    testDir: 'e2e',
    fullyParallel: true,
    forbidOnly: !!process.env.CI,
    reporter: process.env.CI ? 'github' : 'list',
    use: { baseURL: `http://127.0.0.1:${port}` },
    projects: [
        { name: 'chromium', use: { ...devices['Desktop Chrome'] } },
        { name: 'firefox', use: { ...devices['Desktop Firefox'] } },
        { name: 'webkit', use: { ...devices['Desktop Safari'] } },
    ].filter((p) => !only || only.includes(p.name)),
    // Started in order: the server runs OIDC discovery against the mock provider at startup.
    webServer: [
        {
            command: `go run ../internal/auth/oidctest/mockidp --addr 127.0.0.1:${idpPort}`,
            url: `http://127.0.0.1:${idpPort}/.well-known/openid-configuration`,
            reuseExistingServer: false,
        },
        {
            command:
                `sh -c 'd=$(mktemp -d) && exec ../bin/repass-server --address 127.0.0.1 --port ${port} --data-dir "$d/data"` +
                ` --public-url http://127.0.0.1:${port} --oidc-issuer http://127.0.0.1:${idpPort} --oidc-client-id e2e` +
                // Notification mail goes nowhere (nothing listens on port 9); e2e only checks the opt-in.
                ` --smtp-host 127.0.0.1 --smtp-port 9 --smtp-from repass@example.com` +
                // Every test comes from 127.0.0.1; the limits themselves are unit-tested.
                ` --rate-limit-create 100000 --rate-limit-open 100000'`,
            url: `http://127.0.0.1:${port}/healthz`,
            reuseExistingServer: false,
        },
    ],
});
