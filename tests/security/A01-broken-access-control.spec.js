// OWASP Top 10 2021 - A01 Broken Access Control.
// Each test PASSES on APP_MODE=fixed and FAILS on APP_MODE=vulnerable.
// Seed data: message 1 is alice -> carol, order 1 belongs to alice,
// post 2 is alice's private post.
import { test, expect } from '@playwright/test';
import { loginAs, evidence, snapshot } from '../helpers/chirp.js';

test.describe('A01 Broken Access Control', () => {
  test('D01 a user cannot read a direct message they are not part of', { tag: ['@security', '@D01'] }, async ({ playwright, baseURL }, testInfo) => {
    const carol = await loginAs(playwright, baseURL, 'carol');
    expect((await carol.get('/api/messages/1')).status(), 'control: a participant can read it').toBe(200);

    const bob = await loginAs(playwright, baseURL, 'bob');
    const res = await bob.get('/api/messages/1');
    await evidence(testInfo, { request: 'GET /api/messages/1 as bob (message is alice -> carol)', response: await snapshot(res) });
    expect(res.status()).toBe(404);
  });

  test('D02 a user cannot read another user\'s order', { tag: ['@security', '@D02'] }, async ({ playwright, baseURL }, testInfo) => {
    const alice = await loginAs(playwright, baseURL, 'alice');
    expect((await alice.get('/api/orders/1')).status(), 'control: the owner can read it').toBe(200);

    const bob = await loginAs(playwright, baseURL, 'bob');
    const res = await bob.get('/api/orders/1');
    await evidence(testInfo, { request: 'GET /api/orders/1 as bob (order belongs to alice)', response: await snapshot(res) });
    expect(res.status()).toBe(404);
  });

  test('D03 private posts never appear in the public feed API or page', { tag: ['@security', '@D03'] }, async ({ request }, testInfo) => {
    const res = await request.get('/api/feed');
    const { posts } = await res.json();
    expect(posts.length, 'control: the public feed is not empty').toBeGreaterThan(0);
    const leaked = posts.filter((p) => p.visibility !== 'public').map((p) => ({ id: p.id, visibility: p.visibility, body: p.body }));
    const html = await (await request.get('/feed')).text();
    const inHtml = html.includes('PRIVATE: my new phone number');
    await evidence(testInfo, { request: 'GET /api/feed and GET /feed with no session', privatePostsInApi: leaked, privateSeedPostInHtml: inHtml });
    expect(leaked).toEqual([]);
    expect(inHtml).toBe(false);
  });

  test('D04 public user JSON exposes only public fields (no email, hash or TOTP secret)', { tag: ['@security', '@D04'] }, async ({ request }, testInfo) => {
    const allowed = ['displayName', 'id', 'username'];
    const profile = await request.get('/api/users/alice');
    const profileBody = await profile.json();
    const feed = await (await request.get('/api/feed')).json();
    const authorKeys = [...new Set(feed.posts.flatMap((p) => Object.keys(p.author)))].sort();
    await evidence(testInfo, {
      request: 'GET /api/users/alice and GET /api/feed with no session',
      profileStatus: profile.status(),
      profileKeys: Object.keys(profileBody.user).sort(),
      feedAuthorKeys: authorKeys,
      profileBody,
    });
    expect(Object.keys(profileBody.user).sort()).toEqual(allowed);
    expect(authorKeys).toEqual(allowed);
  });

  test('D05 admin API ignores a client-supplied role header', { tag: ['@security', '@D05'] }, async ({ playwright, baseURL }, testInfo) => {
    const admin = await loginAs(playwright, baseURL, 'admin');
    expect((await admin.get('/api/admin/users')).status(), 'control: a real admin gets in').toBe(200);
    const bob = await loginAs(playwright, baseURL, 'bob');
    expect((await bob.get('/api/admin/users')).status(), 'control: a normal user is refused').toBe(403);

    const res = await bob.get('/api/admin/users', { headers: { 'X-User-Role': 'admin' } });
    const snap = await snapshot(res);
    await evidence(testInfo, {
      request: 'GET /api/admin/users as bob with header X-User-Role: admin',
      response: { status: snap.status, body: snap.body.users ? { users: `${snap.body.users.length} user records returned`, first: snap.body.users[0] } : snap.body },
    });
    expect(res.status()).toBe(403);
  });
});
