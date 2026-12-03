# Release checklist (web)

Rerun this list for every release candidate. Copy it into the release ticket and tick each box. Automated gates come first; the manual part covers what the suite does not.

Release candidate: `__________`  Tester: `__________`  Date: `__________`

## 1. Automated gates (must all be green)

- [ ] `npm ci` installs cleanly from the lockfile.
- [ ] `npm run test:fixed`: 17/17 pass (functional release flow, API smoke, baseline validation, 11 security checks).
- [ ] `npm run selftest`: passes. This proves the security checks still fail on the planted defects, so a green run is meaningful and not a test that always passes.
- [ ] `npm run report` then `git diff --exit-code reports/findings-report.md`: no diff.
- [ ] CI run for the release commit is green (same steps as above).

## 2. Functional release flow (manual, 10 minutes, on the release build)

Start it with `npm run start:fixed` and use a browser.

- [ ] Sign-up: valid account is created and the TOTP enrolment secret is shown once.
- [ ] Sign-up: short password, bad email and taken username show a clear error and create nothing.
- [ ] Login: wrong password shows a generic error (does not reveal whether the username exists).
- [ ] Login: correct password goes to the code step; a wrong code is refused; the right code reaches the feed.
- [ ] Feed: a public post appears for visitors; a private post does not.
- [ ] Feed: a post containing `<b>hi</b>` or `<img src=x onerror=alert(1)>` shows as text.
- [ ] Messages: sending to a valid user works; an unknown recipient shows an error.
- [ ] Checkout: each catalog item charges the listed price; quantity limits hold; a declined mock payment creates no order.
- [ ] Logout: returns to login; the back button does not show authenticated data after a reload.

## 3. Security spot checks (OWASP Top 10 2021)

The suite automates these. Repeat by hand only for endpoints added or changed in this release (check the diff), using two accounts in two browser profiles.

- [ ] A01 Access control: every new `/:id` route returns 404 for another user's id. No new public endpoint returns private posts.
- [ ] A01 Data exposure: no response that can reach another user contains email, password hash, TOTP secret, role or internal ids beyond what the UI needs.
- [ ] A01 Admin: admin routes refuse a normal user even with `X-User-Role: admin` or a role field in the body.
- [ ] A03 Injection: new user-controlled output on any server-rendered page is encoded.
- [ ] A04 Business logic: totals, discounts and quantities are computed on the server only.
- [ ] A07 Auth and session: password-only session cannot call authenticated APIs; logout kills the session on the server; failed logins hit the rate limit (6th attempt returns 429).

## 4. Retesting a fix

1. Reproduce with the curl steps in `reports/findings-report.md` on the old build; record the actual result.
2. Run the matching check on the fixed build: `npx playwright test --grep @D0X` (for example `@D01`).
3. Run the full suite and the self-test so the fix did not break the release flow or another check.
4. Close the finding with the test name and the passing run link.

## 5. Sign-off

- [ ] No open Critical or High findings, or each has a written risk acceptance from the product owner.
- [ ] Known limitations noted in the release ticket.

## What changes for iOS and Android

The server-side checks in sections 1 and 3 stay the same: a mobile app talks to the same API, so the IDOR, data-exposure, admin, 2FA, session and price checks run unchanged. What changes is the client side:

- UI flow: replace the Playwright UI test with a device test (XCUITest or Espresso, or Appium/Maestro for one suite on both) on at least one current and one older OS version, phone and small screen.
- Sessions: tokens live in the Keychain (iOS) or Keystore-backed storage (Android), never in plain preferences or logs. Check logout clears them and that the server refuses the old token.
- 2FA: test code autofill (`oneTimeCode` on iOS, SMS Retriever or autofill on Android) and app backgrounding during the code step.
- Transport: TLS only (App Transport Security on iOS, network security config on Android); decide on certificate pinning and test the failure path.
- Payments: in-app digital goods may have to go through Apple In-App Purchase or Google Play Billing instead of a card checkout; test receipt validation on the server, not in the app.
- Data at rest and leaks: screenshots in the app switcher, clipboard, crash reports and analytics must not contain messages or tokens.
- Deep links: links into the app (password reset, message links) must not bypass login.
- Release: run the checklist on the store build (TestFlight or Play internal testing), not a debug build, and keep a forced-update path for security fixes.
