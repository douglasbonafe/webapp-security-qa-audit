// Static part of each finding: what it is, how to reproduce it by hand, and
// the fix. The dynamic part (actual result, evidence, retest status) comes
// from the Playwright JSON results when scripts/generate-report.js runs.
//
// Severity is a QA triage rating (impact x ease of exploitation in this app),
// not a CVSS score.

export const SEVERITY_ORDER = ['Critical', 'High', 'Medium', 'Low'];

export const LOGIN_PREAMBLE = `# Start the vulnerable build in another terminal:
#   APP_MODE=vulnerable npm start          (listens on http://127.0.0.1:3000)
BASE=http://127.0.0.1:3000
# login USER PASSWORD -> cookie jar USER.jar (password step, then TOTP step)
login() {
  curl -s -c "$1.jar" -H 'content-type: application/json' \\
    -d "{\\"username\\":\\"$1\\",\\"password\\":\\"$2\\"}" "$BASE/api/login"; echo
  curl -s -b "$1.jar" -c "$1.jar" -H 'content-type: application/json' \\
    -d "{\\"code\\":\\"$(node scripts/totp.js)\\"}" "$BASE/api/login/2fa"; echo
}`;

export const FINDINGS = [
  {
    id: 'D06',
    title: 'Two-step login can be skipped: a password-only session is fully trusted',
    owasp: 'A07:2021 Identification and Authentication Failures',
    cwe: 'CWE-287 Improper Authentication',
    severity: 'Critical',
    impact: 'Anyone with a leaked or guessed password gets full account access; the TOTP step adds no protection.',
    repro: `curl -s -c alice.jar -H 'content-type: application/json' \\
  -d '{"username":"alice","password":"alice-Passw0rd!"}' "$BASE/api/login"; echo
# Skip POST /api/login/2fa and call authenticated endpoints directly:
curl -s -b alice.jar "$BASE/api/me"; echo
curl -s -b alice.jar "$BASE/api/messages"; echo`,
    expected: 'Both calls return 401 until the TOTP step succeeds.',
    fix: 'Store the login stage on the session and have the auth middleware accept only sessions whose stage is "full" (set after TOTP verification). Rotate the session id when the stage changes.',
    location: 'src/app.js, authed() - grep "PLANTED D06"',
  },
  {
    id: 'D05',
    title: 'Admin API trusts a client-supplied X-User-Role header',
    owasp: 'A01:2021 Broken Access Control',
    cwe: 'CWE-807 Reliance on Untrusted Inputs in a Security Decision',
    severity: 'Critical',
    impact: 'Any logged-in user can read the admin user list (emails and roles of every account) by adding one header.',
    repro: `login bob 'bob-Passw0rd!'
curl -s -b bob.jar -H 'X-User-Role: admin' "$BASE/api/admin/users"; echo`,
    expected: '403 admin only.',
    fix: 'Decide authorisation only from server-side state (the role on the user record loaded from the session). Never read roles or user ids from request headers, query strings or bodies.',
    location: 'src/app.js, isAdmin() - grep "PLANTED D05"',
  },
  {
    id: 'D01',
    title: 'IDOR on GET /api/messages/:id exposes other users\' direct messages',
    owasp: 'A01:2021 Broken Access Control',
    cwe: 'CWE-639 Authorization Bypass Through User-Controlled Key',
    severity: 'High',
    impact: 'Any logged-in user can read every private conversation by iterating message ids.',
    repro: `login bob 'bob-Passw0rd!'
# Message 1 is between alice and carol:
curl -s -b bob.jar "$BASE/api/messages/1"; echo`,
    expected: '404 not found (do not confirm that the id exists).',
    fix: 'Load the message scoped to the caller (sender or recipient equals the session user) and return 404 otherwise. Add the same check to any future edit/delete routes.',
    location: 'src/app.js, GET /api/messages/:id - grep "PLANTED D01"',
  },
  {
    id: 'D02',
    title: 'IDOR on GET /api/orders/:id exposes other users\' orders',
    owasp: 'A01:2021 Broken Access Control',
    cwe: 'CWE-639 Authorization Bypass Through User-Controlled Key',
    severity: 'High',
    impact: 'Any logged-in user can read other customers\' purchase history and totals by iterating order ids.',
    repro: `login bob 'bob-Passw0rd!'
# Order 1 belongs to alice:
curl -s -b bob.jar "$BASE/api/orders/1"; echo`,
    expected: '404 not found.',
    fix: 'Query orders by (id, userId of the session). Prefer non-sequential public ids as defence in depth, but the ownership check is the fix.',
    location: 'src/app.js, GET /api/orders/:id - grep "PLANTED D02"',
  },
  {
    id: 'D09',
    title: 'Stored and reflected XSS on the feed page (post body and search term)',
    owasp: 'A03:2021 Injection',
    cwe: 'CWE-79 Improper Neutralization of Input During Web Page Generation',
    severity: 'High',
    impact: 'A post runs script in every visitor\'s browser (stored); a crafted link runs script for whoever opens it (reflected). Script can act as the victim on same-origin API calls.',
    repro: `login alice 'alice-Passw0rd!'
curl -s -b alice.jar -H 'content-type: application/json' \\
  -d '{"body":"<img src=x onerror=alert(1)>","visibility":"public"}' "$BASE/api/posts"; echo
# Open http://127.0.0.1:3000/feed in a browser: the alert fires.
# Reflected: open http://127.0.0.1:3000/feed?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E
curl -s "$BASE/feed?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E" | grep -o '<p data-testid="search-echo">.*</p>'`,
    expected: 'The payload is shown as text; no script runs.',
    fix: 'HTML-encode every untrusted value at output time (the fixed build uses escapeHtml for post bodies and the search echo). Add a Content-Security-Policy without unsafe-inline as a second layer.',
    location: 'src/app.js, encode - grep "PLANTED D09"; src/views.js feedPage()',
  },
  {
    id: 'D10',
    title: 'Checkout trusts the unit price sent by the client',
    owasp: 'A04:2021 Insecure Design',
    cwe: 'CWE-602 Client-Side Enforcement of Server-Side Security',
    severity: 'High',
    impact: 'A user can buy any product for one cent. With a real payment provider this is direct revenue loss.',
    repro: `login bob 'bob-Passw0rd!'
curl -s -b bob.jar -H 'content-type: application/json' \\
  -d '{"items":[{"sku":"PRO-YEAR","qty":1,"unitCents":1}],"paymentMethod":"mock_card_ok"}' "$BASE/api/checkout"; echo`,
    expected: 'Order total is 9000 cents (catalog price); the client price is ignored.',
    fix: 'Compute every amount on the server from the catalog (or the payment provider\'s price objects). Accept only SKU and quantity from the client; validate quantity bounds.',
    location: 'src/app.js, POST /api/checkout - grep "PLANTED D10"',
  },
  {
    id: 'D03',
    title: 'Private posts are returned by the public feed API and page',
    owasp: 'A01:2021 Broken Access Control',
    cwe: 'CWE-200 Exposure of Sensitive Information to an Unauthorized Actor',
    severity: 'Medium',
    impact: 'Content users marked private is visible to anonymous visitors and search engines.',
    repro: `# No login needed:
curl -s "$BASE/api/feed" | grep -o '"visibility":"private"[^}]*'`,
    expected: 'Only posts with visibility "public" are returned.',
    fix: 'Filter by visibility in the query that backs every public listing (API and server-rendered page), and cover each listing endpoint with a test.',
    location: 'src/app.js, visiblePosts() - grep "PLANTED D03"',
  },
  {
    id: 'D04',
    title: 'User JSON leaks email, password hash and TOTP secret',
    owasp: 'A01:2021 Broken Access Control',
    cwe: 'CWE-359 Exposure of Private Personal Information / CWE-200',
    severity: 'High',
    impact: 'Anonymous callers can harvest every user\'s email, password hash (offline cracking) and TOTP secret (defeats two-step login).',
    repro: `# No login needed:
curl -s "$BASE/api/users/alice"; echo`,
    expected: 'Only id, username and displayName.',
    fix: 'Serialise users through an explicit allow-list DTO (publicUser) for every response that can reach other users, including authors embedded in posts. Never spread the database record into a response.',
    location: 'src/app.js, userJson() - grep "PLANTED D04"',
  },
  {
    id: 'D07',
    title: 'Logout does not invalidate the server-side session',
    owasp: 'A07:2021 Identification and Authentication Failures',
    cwe: 'CWE-613 Insufficient Session Expiration',
    severity: 'Medium',
    impact: 'A session id captured before logout (shared computer, proxy log, XSS) keeps working after the user logs out.',
    repro: `login bob 'bob-Passw0rd!'
cp bob.jar bob-before-logout.jar
curl -s -b bob.jar -c bob.jar -X POST "$BASE/api/logout"; echo
# Replay the old cookie:
curl -s -b bob-before-logout.jar "$BASE/api/me"; echo`,
    expected: '401 after logout.',
    fix: 'Delete the session from the server-side store on logout (and on password change), not only the browser cookie. Add an absolute session lifetime.',
    location: 'src/app.js, POST /api/logout - grep "PLANTED D07"',
  },
  {
    id: 'D08',
    title: 'No rate limit or lockout on failed logins',
    owasp: 'A07:2021 Identification and Authentication Failures',
    cwe: 'CWE-307 Improper Restriction of Excessive Authentication Attempts',
    severity: 'Medium',
    impact: 'Unlimited password guessing and credential stuffing against any account.',
    repro: `for i in 1 2 3 4 5; do
  curl -s -o /dev/null -w '%{http_code}\\n' -H 'content-type: application/json' \\
    -d '{"username":"dave","password":"wrong"}' "$BASE/api/login"
done
# Sixth attempt with the correct password still succeeds:
curl -s -o /dev/null -w '%{http_code}\\n' -H 'content-type: application/json' \\
  -d '{"username":"dave","password":"dave-Passw0rd!"}' "$BASE/api/login"`,
    expected: '429 with Retry-After on the sixth attempt.',
    fix: 'Count failures per account and per source and refuse further attempts for a cool-down window (the fixed build allows 5 per 15 minutes per username+IP). Also limit TOTP attempts per pending session.',
    location: 'src/app.js, POST /api/login - grep "PLANTED D08"',
  },
];
