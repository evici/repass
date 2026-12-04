import { expect, test } from '@playwright/test'

// R11: the e2e server logs in through the mock OIDC provider (internal/auth/oidctest),
// which approves at once as user@example.com.
test('R11: log in with OIDC and log out', async ({ page }) => {
  await page.goto('/')
  await page.getByRole('link', { name: 'Log in' }).click()
  await expect(page.getByText('Signed in as user@example.com')).toBeVisible()
  await expect(page).toHaveURL(/\/$/)
  const session = (await page.context().cookies()).find((c) => c.name === 'repass_session')
  expect(session).toMatchObject({ httpOnly: true, sameSite: 'Lax' })

  await page.getByRole('button', { name: 'Log out' }).click()
  await expect(page.getByRole('link', { name: 'Log in' })).toBeVisible()
  expect((await page.context().cookies()).find((c) => c.name === 'repass_session')).toBeUndefined()
})

test('R11.2: with auth required, an anonymous visitor is asked to log in before creating', async ({ page }) => {
  await page.route('/api/config', async (route) => {
    const res = await route.fetch()
    const cfg = await res.json()
    await route.fulfill({ response: res, json: { ...cfg, auth: { ...cfg.auth, required: true, user: null } } })
  })
  for (const path of ['/', '/r/new']) {
    await page.goto(path)
    await expect(page.getByText('Log in to continue')).toBeVisible()
    await expect(page.getByRole('main').getByRole('link', { name: 'Log in' })).toHaveAttribute('href', '/auth/login')
    await expect(page.getByRole('button', { name: /Create/ })).toHaveCount(0)
  }
})
