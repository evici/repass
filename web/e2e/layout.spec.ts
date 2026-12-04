import { expect, test } from './fixtures.ts'

test('the header shows the brand and a theme toggle that persists across reloads', async ({ page }) => {
  await page.emulateMedia({ colorScheme: 'light' })
  await page.goto('/r/new')
  const header = page.getByRole('banner')
  await expect(header.getByRole('link', { name: 'repass' })).toHaveAttribute('href', '/')
  await expect(page.locator('html')).not.toHaveClass(/dark/)

  await header.getByRole('button', { name: 'Switch to dark theme' }).click()
  await expect(page.locator('html')).toHaveClass(/dark/)
  await page.reload()
  await expect(page.locator('html')).toHaveClass(/dark/)

  await header.getByRole('button', { name: 'Switch to light theme' }).click()
  await expect(page.locator('html')).not.toHaveClass(/dark/)
})

test('without a saved choice the theme follows the OS', async ({ page }) => {
  await page.emulateMedia({ colorScheme: 'dark' })
  await page.goto('/')
  await expect(page.locator('html')).toHaveClass(/dark/)
  await expect(page.getByRole('banner').getByRole('button', { name: 'Switch to light theme' })).toBeVisible()
  await page.emulateMedia({ colorScheme: 'light' })
  await expect(page.locator('html')).not.toHaveClass(/dark/)
})

test('the footer says what repass is and links to the source', async ({ page }) => {
  await page.goto('/')
  const footer = page.getByRole('contentinfo')
  await expect(footer.getByRole('link', { name: 'repass', exact: true })).toHaveAttribute(
    'href',
    'https://github.com/evici/repass',
  )
  await expect(footer.getByRole('link', { name: 'repass on GitHub' })).toHaveAttribute(
    'href',
    'https://github.com/evici/repass',
  )
})

test('the app still renders when storage is blocked', async ({ page }) => {
  await page.addInitScript(() =>
    Object.defineProperty(window, 'localStorage', {
      get() {
        throw new DOMException('blocked', 'SecurityError')
      },
    }),
  )
  await page.goto('/')
  await expect(page.getByRole('button', { name: 'Create secret link' })).toBeVisible()
  await page.getByRole('banner').getByRole('button', { name: /^Switch to/ }).click()
  await expect(page.getByRole('button', { name: 'Create secret link' })).toBeVisible()
})
