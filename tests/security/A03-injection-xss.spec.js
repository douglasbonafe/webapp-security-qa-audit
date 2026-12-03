// OWASP Top 10 2021 - A03 Injection (cross-site scripting) and input validation.
import { test, expect } from '@playwright/test';
import { loginAs, evidence } from '../helpers/chirp.js';

test.describe('A03 Injection', () => {
  test('D09 stored XSS: a post body is rendered as text, not HTML', { tag: ['@security', '@D09'] }, async ({ page, playwright, baseURL }, testInfo) => {
    const payload = '<img src=x onerror="window.__xss=\'stored\'">';
    const alice = await loginAs(playwright, baseURL, 'alice');
    const created = await alice.post('/api/posts', { data: { body: payload, visibility: 'public' } });
    expect(created.status()).toBe(201);
    const postId = (await created.json()).post.id;

    await page.goto('/feed');
    const fired = await page.evaluate(() => window.__xss ?? null);
    const fragment = await page.locator(`[data-post-id="${postId}"] .body`).innerHTML();
    await evidence(testInfo, { request: `POST /api/posts as alice with body ${payload}; then open /feed as a visitor`, renderedHtml: fragment, scriptExecuted: fired });
    expect(fired).toBeNull();
    await expect(page.locator(`[data-post-id="${postId}"] .body`)).toHaveText(payload);
  });

  test('D09 reflected XSS: the search term is echoed as text, not HTML', { tag: ['@security', '@D09'] }, async ({ page }, testInfo) => {
    const payload = '<script>window.__xss=\'reflected\'</script>';
    await page.goto(`/feed?q=${encodeURIComponent(payload)}`);
    const fired = await page.evaluate(() => window.__xss ?? null);
    const fragment = await page.getByTestId('search-echo').innerHTML();
    await evidence(testInfo, { request: `GET /feed?q=${encodeURIComponent(payload)}`, renderedHtml: fragment, scriptExecuted: fired });
    expect(fired).toBeNull();
    await expect(page.getByTestId('search-echo')).toContainText(payload);
  });

  test('input validation rejects bad post and message payloads', { tag: ['@baseline'] }, async ({ playwright, baseURL }) => {
    const bob = await loginAs(playwright, baseURL, 'bob');
    expect((await bob.post('/api/posts', { data: { body: 'x'.repeat(501) } })).status()).toBe(400);
    expect((await bob.post('/api/posts', { data: { body: 'hi', visibility: 'friends' } })).status()).toBe(400);
    expect((await bob.post('/api/posts', { data: { body: { $gt: '' } } })).status()).toBe(400);
    expect((await bob.post('/api/messages', { data: { to: 'nobody_here', body: 'hi' } })).status()).toBe(400);
    const malformed = await bob.post('/api/posts', { headers: { 'content-type': 'application/json' }, data: '{"body":' });
    expect(malformed.status()).toBe(400);
    expect(await malformed.json()).toEqual({ error: 'invalid JSON' });
  });
});
