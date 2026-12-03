# webapp-security-qa-audit

End-to-end and security QA for a small web app with sign-up, two-step login, a feed, direct messages and a checkout. The checks are organised by OWASP Top 10 2021, the findings report is generated from the test run, and a self-test proves the security checks catch real defects.

Author: Douglas S. Bonafe

## The problem

Apps like this often pass every functional test and still ship with broken access control, data leaking into API responses, weak session handling or a price the client can change. A happy-path suite cannot see those defects, because the happy path still works. The QA job is to write checks that a correct build passes and a broken build fails, retest the fixes, and hand over a report a developer can act on.

This repo shows that work on a demo app built for the purpose. It is QA with security awareness, not a penetration test: no scanners, no fuzzing, no exploitation beyond proving each defect.

## What the repo proves

- **Chirp**, a small Express app (API plus minimal HTML pages), ships in two builds selected by `APP_MODE`:
  - `APP_MODE=fixed`: the correct build.
  - `APP_MODE=vulnerable`: the same code with 10 planted defects, each marked `PLANTED Dxx` in `src/app.js`.
- A Playwright suite (API and browser tests) with 11 security checks across A01, A03, A04 and A07, plus a functional release flow (sign-up, TOTP login, post, message, checkout) and baseline input-validation checks.
- `npm run selftest` runs the suite against both builds and asserts:
  1. fixed build: every test passes;
  2. vulnerable build: every functional and baseline test passes, every security test fails at its final assertion, and every planted defect is caught;
  3. one run per defect (`APP_DEFECTS=D01`, then `D02`, ...): only the tests for that defect fail. This is a mutation-style check: each test catches its own defect and does not depend on another.
- `reports/findings-report.md` is written by `npm run report` from the JSON results. The actual result and the evidence in each finding come from the failing test, not from hand-written text. The curl reproduction steps were run by hand against both builds.
- `RELEASE_CHECKLIST.md`: a rerunnable web release checklist, with notes on what changes for iOS and Android.
- CI runs both builds and fails if the committed report differs from a regenerated one.

## Quick start

Requires Node 20 or newer.

```bash
npm ci
npx playwright install chromium     # once; add --with-deps on a fresh Linux box
npm run test:fixed                  # fixed build: all tests pass
npm run test:vulnerable             # vulnerable build: security tests fail (expected)
npm run verify                      # self-test on both builds + regenerate the report
```

Run the app yourself:

```bash
APP_MODE=vulnerable npm start       # http://127.0.0.1:3000
APP_MODE=fixed npm start
npm run totp                        # current 6-digit code for the demo TOTP secret
```

Seed accounts (synthetic): `alice`, `bob`, `carol`, `dave`, `admin`, with passwords in `src/store.js`.

## Real output

`npm run verify` on this machine (end of output, pasted verbatim):

```text
=== Summary ===
fixed:      17/17 passed
vulnerable: 11 security tests failed as expected, 6 functional/baseline passed
defect  caught-by(all-on)  isolation
D01     1                  caught by 1, no other test affected
D02     1                  caught by 1, no other test affected
D03     1                  caught by 1, no other test affected
D04     1                  caught by 1, no other test affected
D05     1                  caught by 1, no other test affected
D06     1                  caught by 1, no other test affected
D07     1                  caught by 1, no other test affected
D08     1                  caught by 1, no other test affected
D09     2                  caught by 2, no other test affected
D10     1                  caught by 1, no other test affected

SELFTEST PASSED: all 17 tests green on fixed; all 10 planted defects caught on vulnerable, each in isolation.
reports/findings-report.md written: 10 findings, 11 security checks.
```

The full self-test takes about two minutes (12 Playwright runs). `npm run selftest:quick` skips the per-defect runs.

## What each test checks

| File | Category | Check | Defect on vulnerable build |
|------|----------|-------|----------------------------|
| `tests/security/A01-broken-access-control.spec.js` | A01 | Bob cannot read a message between Alice and Carol | D01 IDOR on `/api/messages/:id` |
| | A01 | Bob cannot read Alice's order | D02 IDOR on `/api/orders/:id` |
| | A01 | Private posts are absent from `/api/feed` and `/feed` | D03 missing visibility filter |
| | A01 | Public user JSON has only `id`, `username`, `displayName` | D04 email, password hash and TOTP secret leaked |
| | A01 | `X-User-Role: admin` does not open the admin API | D05 role read from a client header |
| `tests/security/A03-injection-xss.spec.js` | A03 | A post body with an `onerror` payload renders as text (browser test) | D09 stored XSS |
| | A03 | A `<script>` search term renders as text (browser test) | D09 reflected XSS |
| | baseline | Oversized, wrongly typed and malformed JSON payloads get 400 | none (passes on both) |
| `tests/security/A04-insecure-design.spec.js` | A04 | Checkout charges the catalog price, not `unitCents` from the client | D10 client-controlled price |
| | baseline | Bad quantity, unknown SKU, empty cart, declined mock payment are refused | none |
| `tests/security/A07-auth-failures.spec.js` | A07 | A password-only session cannot call authenticated APIs | D06 TOTP step skippable |
| | A07 | A session id replayed after logout gets 401 | D07 session not invalidated |
| | A07 | 5 wrong passwords, then the right one, returns 429 | D08 no login rate limit |
| `tests/functional/release-flow.spec.js` | functional | Browser: sign-up, password step, wrong then right TOTP code, post, message, checkout, logout | none |
| `tests/functional/api-smoke.spec.js` | functional | Health, catalog, sign-up validation, post/message/checkout via API, wrong password and code refused | none |

Each security test has a positive control where it makes sense (for example, the message's own participant can read it), so a 404 cannot pass just because the endpoint is broken. Evidence is attached before the final assertion, and the self-test rejects a failure that happened before the evidence was recorded.

## Repository layout

```text
src/            Chirp app (Express), in-memory store, TOTP, HTML view
public/         static pages: sign-up, login, 2FA, messages, checkout
tests/          Playwright specs by OWASP category, functional flow, helpers
audit/          findings catalog (title, severity, curl steps, fix) and results parser
scripts/        selftest.js, generate-report.js, totp.js
reports/        findings-report.md (generated)
```

## What is simulated

- **The app is a demo.** Chirp was written for this repo, and the 10 defects were planted on purpose. The findings are about this demo, not a client system.
- **Data is synthetic.** Seed users, messages, posts and orders are made up and live in memory; restarting the server resets them.
- **Checkout is a mock.** No Stripe or other payment provider is called. A payment succeeds when `paymentMethod` is the test value `mock_card_ok`. Stripe test-mode integration is covered in a separate repo.
- **TOTP uses one fixed, public test secret** (`JBSWY3DPEHPK3PXP`) for every account, so tests and curl steps can compute codes. The algorithm is real RFC 6238; the shared secret is not how a real app would enrol users.
- **Severity ratings** are QA triage judgements, not CVSS scores.

## Honest limits

- Four OWASP categories are tested (A01, A03, A04, A07). A02, A05, A06, A08, A09, A10 and CSRF are listed as not covered in the report.
- Security headers, HTTPS and the cookie `Secure` flag are absent because this runs on localhost.
- The planted defects are clear, single-cause bugs. Real defects are often partial (one role, one field, one code path) and need exploratory testing on top of a suite like this.
- The rate limiter is in memory and per process; a real deployment needs a shared store.
- Tests run with one worker on purpose so ids, and therefore the report, are reproducible.

## License

MIT, see `LICENSE`.
