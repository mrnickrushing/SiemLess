import { defineConfig, devices } from '@playwright/test';

/**
 * End-to-end tests against a running SiemLess (API + built UI), e.g.
 *   E2E_BASE_URL=http://127.0.0.1:8000 E2E_ADMIN_PASSWORD=... npx playwright test --trace off
 * CI (.github/workflows/e2e.yml) starts PostgreSQL, Redis and the app first.
 */
export default defineConfig({
  testDir: './e2e',
  timeout: 60_000,
  expect: { timeout: 15_000 },
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  outputDir: 'test-results',
  use: {
    baseURL: process.env.E2E_BASE_URL ?? 'http://127.0.0.1:8000',
    screenshot: 'only-on-failure',
    trace: 'off',
    viewport: { width: 1440, height: 900 },
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'], viewport: { width: 1440, height: 900 } } }],
});
