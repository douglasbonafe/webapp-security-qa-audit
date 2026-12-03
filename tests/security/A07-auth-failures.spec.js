// OWASP Top 10 2021 - A07 Identification and Authentication Failures.
import { test, expect } from '@playwright/test';
import { loginAs, password, evidence, snapshot } from '../helpers/chirp.js';

test.describe('A07 Identification and Authentication Failures', () => {
  test('D06 the TOTP step cannot be skipped after the password step', { tag: ['@security', '@D06'] }, async ({ playwright, baseURL }, testInfo) => {
    const ctx = await playwright.request.newContext({ baseURL });
    const step1 = await ctx.post('/api/login', { data: { username: 'alice', password: password('alice') } });
    expect(step1.status()).toBe(200);
    expect(await step1.json()).toEqual({ stage: 'totp_required' });

    const me = await ctx.get('/api/me');
    const inbox = await ctx.get('/api/messages');
    await evidence(testInfo, {
      request: 'POST /api/login (password only, no TOTP), then GET /api/me and GET /api/messages with that cookie',
      me: await snapshot(me),
      messages: await snapshot(inbox),
    });
    expect(me.status()).toBe(401);
    expect(inbox.status()).toBe(401);
  });

  test('D07 logout invalidates the session on the server', { tag: ['@security', '@D07'] }, async ({ playwright, baseURL }, testInfo) => {
    const bob = await loginAs(playwright, baseURL, 'bob');
    const sid = (await bob.storageState()).cookies.find((c) => c.name === 'sid').value;
    expect((await bob.post('/api/logout')).status()).toBe(200);

    const attacker = await playwright.request.newContext({ baseURL });
    const replay = await attacker.get('/api/me', { headers: { cookie: `sid=${sid}` } });
    await evidence(testInfo, { request: 'log in as bob, POST /api/logout, then GET /api/me replaying the old sid cookie', response: await snapshot(replay) });
    expect(replay.status()).toBe(401);
  });

  test('D08 repeated failed logins are rate limited', { tag: ['@security', '@D08'] }, async ({ playwright, baseURL }, testInfo) => {
    const ctx = await playwright.request.newContext({ baseURL });
    const statuses = [];
    for (let i = 0; i < 5; i += 1) {
      statuses.push((await ctx.post('/api/login', { data: { username: 'dave', password: `wrong-guess-${i}` } })).status());
    }
    // Sixth attempt uses the RIGHT password: after 5 failures it must still be refused.
    const sixth = await ctx.post('/api/login', { data: { username: 'dave', password: password('dave') } });
    statuses.push(sixth.status());
    await evidence(testInfo, { request: '5 x POST /api/login for dave with wrong passwords, then 1 with the correct password', statuses, retryAfter: sixth.headers()['retry-after'] ?? null });
    expect(statuses.slice(0, 5)).toEqual([401, 401, 401, 401, 401]);
    expect(statuses[5]).toBe(429);
  });
});
