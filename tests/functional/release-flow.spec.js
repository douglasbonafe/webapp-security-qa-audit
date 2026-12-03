// Functional E2E release flow through the browser UI:
// sign-up -> password step -> TOTP step -> post -> direct message -> mock checkout.
// Must pass on BOTH builds: the planted defects do not break the happy path,
// which is exactly why they ship unnoticed without security tests.
import { test, expect } from '@playwright/test';
import { totp } from '../../src/totp.js';

test.describe('Release flow (UI)', () => {
  test('a new user signs up, logs in with TOTP, posts, messages and checks out', { tag: ['@functional'] }, async ({ page }) => {
    const username = 'qa_release'; // fixed name: the server starts with fresh in-memory data each run
    const pwd = 'release-Passw0rd!';

    await test.step('sign up and see the TOTP enrolment secret', async () => {
      await page.goto('/signup');
      await page.getByTestId('signup-username').fill(username);
      await page.getByTestId('signup-email').fill(`${username}@example.test`);
      await page.getByTestId('signup-password').fill(pwd);
      await page.getByTestId('signup-submit').click();
      await expect(page.getByTestId('totp-secret')).toHaveText(/^[A-Z2-7]{16}$/);
      await page.getByTestId('go-login').click();
    });

    await test.step('log in: password step then TOTP step', async () => {
      await expect(page).toHaveURL(/\/login$/);
      await page.getByTestId('login-username').fill(username);
      await page.getByTestId('login-password').fill(pwd);
      await page.getByTestId('login-submit').click();
      await expect(page).toHaveURL(/\/2fa$/);
      await page.getByTestId('totp-code').fill('000000');
      await page.getByTestId('totp-submit').click();
      await expect(page.getByTestId('error')).toHaveText('invalid code');
      await page.getByTestId('totp-code').fill(totp());
      await page.getByTestId('totp-submit').click();
      await expect(page).toHaveURL(/\/feed$/);
      await expect(page.getByTestId('whoami')).toHaveText(`@${username}`);
    });

    await test.step('publish a public post and see it in the feed', async () => {
      const text = `Release check post by ${username}`;
      await page.getByTestId('compose-body').fill(text);
      await page.getByTestId('compose-submit').click();
      await expect(page.getByTestId('post').filter({ hasText: text })).toHaveCount(1);
    });

    await test.step('send a direct message to alice', async () => {
      await page.goto('/messages');
      await page.getByTestId('message-to').fill('alice');
      await page.getByTestId('message-body').fill('Hi Alice, release check.');
      await page.getByTestId('message-submit').click();
      await expect(page.getByTestId('message')).toHaveText([`@${username} -> @alice: Hi Alice, release check.`]);
    });

    await test.step('buy Chirp Pro (12 months) through the mock checkout', async () => {
      await page.goto('/checkout');
      await page.getByTestId('checkout-sku').selectOption('PRO-YEAR');
      await page.getByTestId('checkout-submit').click();
      await expect(page.getByTestId('receipt')).toBeVisible();
      await expect(page.getByTestId('order-total')).toHaveText('$90.00');
    });

    await test.step('log out returns to the login page', async () => {
      await page.goto('/feed');
      await page.getByTestId('logout').click();
      await expect(page).toHaveURL(/\/login$/);
    });
  });
});
