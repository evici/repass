import { test as base, expect } from '@playwright/test';

// Every test runs under the server's enforced CSP (R14.2, A3) and fails on a violation.
export const test = base.extend<{ cspViolations: void }>({
    cspViolations: [
        async ({ page }, use) => {
            const violations: string[] = [];
            page.on('console', (m) => {
                if (/Content Security Policy|CSP violation/i.test(m.text()))
                    violations.push(m.text());
            });
            await page.addInitScript(() =>
                document.addEventListener('securitypolicyviolation', (e) =>
                    console.error(`CSP violation: ${e.violatedDirective} ${e.blockedURI}`),
                ),
            );
            await use();
            expect(violations, 'CSP violations').toEqual([]);
        },
        { auto: true },
    ],
});

export { expect };
