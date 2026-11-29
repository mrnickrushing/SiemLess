import { expect, test, type Page } from '@playwright/test';

/**
 * The analyst journeys a reviewer would try first, against a real backend:
 * sign in, see an attack become an alert, hunt for it, look at the response
 * playbooks, and onboard a new log source end to end.
 */

const ADMIN = process.env.E2E_ADMIN_USER ?? 'admin';
const PASSWORD = process.env.E2E_ADMIN_PASSWORD ?? '';
const SHOTS = process.env.E2E_SCREENSHOTS; // directory: save full-page screenshots of each journey

async function shot(page: Page, name: string) {
  if (SHOTS) await page.screenshot({ path: `${SHOTS}/${name}.png`, fullPage: false });
}

async function signIn(page: Page) {
  await page.goto('/login');
  await page.getByLabel('Username').fill(ADMIN);
  await page.getByLabel('Password', { exact: true }).fill(PASSWORD);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Security Overview' })).toBeVisible();
}

test.beforeAll(() => {
  expect(PASSWORD, 'set E2E_ADMIN_PASSWORD').not.toBe('');
});

test('wrong password is refused and the right one signs in', async ({ page }) => {
  await page.goto('/login');
  await page.getByLabel('Username').fill(ADMIN);
  await page.getByLabel('Password', { exact: true }).fill('definitely-not-the-password');
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByText('Invalid credentials')).toBeVisible();
  await signIn(page);
  await shot(page, 'dashboard');
});

test('an SSH brute force becomes an alert, and hunting finds the attacker', async ({ page }) => {
  await signIn(page);
  const attacker = `203.0.113.${10 + Math.floor(Math.random() * 200)}`;
  // RFC 3164 timestamps for "now" (UTC), as a live shipper would send them.
  const now = new Date();
  const mon = now.toLocaleString('en-US', { month: 'short', timeZone: 'UTC' });
  const day = String(now.getUTCDate()).padStart(2, ' ');
  const hms = now.toISOString().slice(11, 19);
  const lines = Array.from({ length: 8 }, (_, i) =>
    `${mon} ${day} ${hms} web01 sshd[${4000 + i}]: Failed password for root from ${attacker} port ${50000 + i} ssh2`,
  ).join('\n');
  // Same endpoint a log shipper uses, authenticated with this session's token (the session
  // cookie is Secure, which Playwright's API client will not send over plain http).
  const session = (await page.context().cookies()).find((c) => c.name === 'access_token')?.value;
  const ingest = await page.request.post('/api/v1/ingest/lines?log_source=e2e', {
    data: lines, headers: { 'Content-Type': 'text/plain', Authorization: `Bearer ${session}` },
  });
  expect(ingest.ok(), `${ingest.status()} ${await ingest.text()}`).toBeTruthy();
  expect((await ingest.json()).stored).toBe(8);

  await page.goto('/alerts');
  await expect(page.getByRole('heading', { name: 'Alerts' })).toBeVisible();
  await expect(page.getByText(`SSH Brute Force from ${attacker}`).first()).toBeVisible();
  await shot(page, 'alert-queue');

  await page.goto('/search');
  const box = page.getByPlaceholder(/source_ip:192\.168\.1\.1/);
  await box.fill(`action:failed earliest=-24h | stats count() as fails by source_ip | sort -fails | head 20`);
  await page.getByRole('button', { name: 'Run' }).click();
  await expect(page.getByText(attacker).first()).toBeVisible();
  await shot(page, 'hunt');
});

test('the response playbook library loads with its approval gates', async ({ page }) => {
  await signIn(page);
  await page.goto('/playbooks');
  await expect(page.getByRole('heading', { name: 'Response Playbooks' })).toBeVisible();
  await expect(page.getByText(/1[0-9] playbooks-as-code/)).toBeVisible();
  await expect(page.getByText(/human approval gates/)).toBeVisible();
  await shot(page, 'playbooks');
});

test('onboarding a new source: ingest token, config, first event', async ({ page }) => {
  await signIn(page);
  await page.goto('/onboarding');
  await expect(page.getByRole('heading', { name: 'Add a data source' })).toBeVisible();
  await page.getByRole('radio', { name: /Linux host \(Vector\)/ }).click();
  await page.getByRole('button', { name: 'Create ingest token' }).click();
  await expect(page.getByText(/Token created and filled into the config/)).toBeVisible();
  // The generated config carries the real token, not the placeholder.
  await expect(page.locator('pre').first()).not.toContainText('<INGEST_TOKEN>');
  await page.getByRole('button', { name: 'Send a test event' }).click();
  await expect(page.getByText(/First event received from/)).toBeVisible({ timeout: 30_000 });
  await shot(page, 'onboarding');
});
