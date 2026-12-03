// Shared test helpers: log in through both steps, sign up fresh users,
// and attach redacted evidence that the report generator reads back.
import { expect } from '@playwright/test';
import { totp } from '../../src/totp.js';
import { SEED_USERS } from '../../src/store.js';

export const password = (username) => SEED_USERS.find((u) => u.username === username).password;

/** New API context logged in as `username` (password step + TOTP step). */
export async function loginAs(playwright, baseURL, username, pwd = password(username)) {
  const ctx = await playwright.request.newContext({ baseURL });
  const step1 = await ctx.post('/api/login', { data: { username, password: pwd } });
  expect(step1.status(), `password step for ${username}`).toBe(200);
  const step2 = await ctx.post('/api/login/2fa', { data: { code: totp() } });
  expect(step2.status(), `TOTP step for ${username}`).toBe(200);
  return ctx;
}

/** Log a browser page in through the API (cookies are shared with the page). */
export async function loginPage(page, username) {
  const r1 = await page.request.post('/api/login', { data: { username, password: password(username) } });
  expect(r1.status()).toBe(200);
  const r2 = await page.request.post('/api/login/2fa', { data: { code: totp() } });
  expect(r2.status()).toBe(200);
}

const SECRET_KEYS = new Set(['passwordHash', 'totpSecret', 'sid', 'cookie', 'set-cookie']);

/** Replace secret values with a marker that keeps their presence visible. */
export function redact(value) {
  if (Array.isArray(value)) return value.map(redact);
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) =>
      SECRET_KEYS.has(k) && typeof v === 'string' ? [k, `<redacted: ${v.split('$')[0] === 'scrypt' ? 'scrypt hash' : `${v.length} chars`}>`] : [k, redact(v)]));
  }
  return value;
}

/** Attach evidence (JSON) to the test result. Called before the assertion so
 *  failing tests carry what was actually observed. */
export async function evidence(testInfo, data) {
  await testInfo.attach('evidence', { body: JSON.stringify(redact(data), null, 2), contentType: 'application/json' });
}

export async function snapshot(res) {
  let body;
  try { body = await res.json(); } catch { body = await res.text(); }
  return { status: res.status(), body };
}
