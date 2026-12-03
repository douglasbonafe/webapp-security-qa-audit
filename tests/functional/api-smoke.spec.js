// Functional API checks for the same release flow, faster than the UI test
// and useful when retesting a fix. Must pass on both builds.
import { test, expect } from '@playwright/test';
import { loginAs } from '../helpers/chirp.js';

test.describe('API smoke', () => {
  test('health, catalog and sign-up validation', { tag: ['@functional'] }, async ({ request }) => {
    expect((await request.get('/healthz')).ok()).toBe(true);
    const catalog = (await (await request.get('/api/catalog')).json()).items;
    expect(catalog.map((c) => c.sku)).toEqual(['PRO-MONTH', 'PRO-YEAR', 'TIP-5']);
    expect((await request.post('/api/signup', { data: { username: 'x', password: 'short', email: 'nope' } })).status()).toBe(400);
    expect((await request.post('/api/signup', { data: { username: 'alice', password: 'long-enough-1', email: 'a@example.test' } })).status()).toBe(409);
  });

  test('a logged-in user can post, message, check out and list their own data', { tag: ['@functional'] }, async ({ playwright, baseURL }) => {
    const bob = await loginAs(playwright, baseURL, 'bob');
    expect((await (await bob.get('/api/me')).json()).user.username).toBe('bob');
    expect((await bob.post('/api/posts', { data: { body: 'API smoke post', visibility: 'private' } })).status()).toBe(201);
    const mine = (await (await bob.get('/api/posts/mine')).json()).posts;
    expect(mine.some((p) => p.body === 'API smoke post' && p.visibility === 'private')).toBe(true);

    const sent = await bob.post('/api/messages', { data: { to: 'alice', body: 'API smoke message' } });
    expect(sent.status()).toBe(201);
    const msgId = (await sent.json()).message.id;
    expect((await bob.get(`/api/messages/${msgId}`)).status()).toBe(200);

    const order = await bob.post('/api/checkout', { data: { items: [{ sku: 'TIP-5', qty: 2 }], paymentMethod: 'mock_card_ok' } });
    expect(order.status()).toBe(201);
    const { order: o } = await order.json();
    expect(o.totalCents).toBe(1000);
    expect((await bob.get(`/api/orders/${o.id}`)).status()).toBe(200);
    expect((await (await bob.get('/api/orders')).json()).orders.map((x) => x.id)).toContain(o.id);
  });

  test('wrong password and wrong TOTP code are refused', { tag: ['@functional'] }, async ({ playwright, baseURL }) => {
    const ctx = await playwright.request.newContext({ baseURL });
    expect((await ctx.post('/api/login', { data: { username: 'carol', password: 'not-her-password' } })).status()).toBe(401);
    expect((await ctx.post('/api/login/2fa', { data: { code: '123456' } })).status()).toBe(401);
    expect((await ctx.post('/api/login', { data: { username: 'carol', password: 'carol-Passw0rd!' } })).status()).toBe(200);
    expect((await ctx.post('/api/login/2fa', { data: { code: '000000' } })).status()).toBe(401);
  });
});
