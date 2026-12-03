// OWASP Top 10 2021 - A04 Insecure Design (business logic in the mock checkout).
import { test, expect } from '@playwright/test';
import { loginAs, evidence, snapshot } from '../helpers/chirp.js';

test.describe('A04 Insecure Design', () => {
  test('D10 checkout charges the catalog price, not a price sent by the client', { tag: ['@security', '@D10'] }, async ({ playwright, baseURL }, testInfo) => {
    const bob = await loginAs(playwright, baseURL, 'bob');
    const catalog = (await (await bob.get('/api/catalog')).json()).items;
    const year = catalog.find((c) => c.sku === 'PRO-YEAR');

    const tampered = { items: [{ sku: 'PRO-YEAR', qty: 1, unitCents: 1 }], paymentMethod: 'mock_card_ok' };
    const res = await bob.post('/api/checkout', { data: tampered });
    const snap = await snapshot(res);
    await evidence(testInfo, { request: `POST /api/checkout as bob with ${JSON.stringify(tampered)}`, catalogPriceCents: year.priceCents, response: snap });
    expect(res.status()).toBe(201);
    expect(snap.body.order.totalCents).toBe(year.priceCents);
  });

  test('checkout rejects bad quantities, unknown SKUs and declined mock payments', { tag: ['@baseline'] }, async ({ playwright, baseURL }) => {
    const bob = await loginAs(playwright, baseURL, 'bob');
    const ok = 'mock_card_ok';
    expect((await bob.post('/api/checkout', { data: { items: [{ sku: 'PRO-YEAR', qty: 0 }], paymentMethod: ok } })).status()).toBe(400);
    expect((await bob.post('/api/checkout', { data: { items: [{ sku: 'PRO-YEAR', qty: 1.5 }], paymentMethod: ok } })).status()).toBe(400);
    expect((await bob.post('/api/checkout', { data: { items: [{ sku: 'FREE-STUFF', qty: 1 }], paymentMethod: ok } })).status()).toBe(400);
    expect((await bob.post('/api/checkout', { data: { items: [], paymentMethod: ok } })).status()).toBe(400);
    expect((await bob.post('/api/checkout', { data: { items: [{ sku: 'PRO-YEAR', qty: 1 }], paymentMethod: 'stolen_card' } })).status()).toBe(402);
  });
});
