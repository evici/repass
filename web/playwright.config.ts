import { defineConfig, devices } from '@playwright/test'

// Runs against the built server binary (make build) on a fresh data dir.
const port = Number(process.env.E2E_PORT ?? 18765)
// E2E_BROWSERS=chromium,webkit limits the run (Playwright's Firefox does not start on macOS 27; CI covers it).
const only = process.env.E2E_BROWSERS?.split(',')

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
  webServer: {
    command: `sh -c 'd=$(mktemp -d) && exec ../bin/repass-server --address 127.0.0.1 --port ${port} --data-dir "$d/data"'`,
    url: `http://127.0.0.1:${port}/healthz`,
    reuseExistingServer: false,
  },
})
