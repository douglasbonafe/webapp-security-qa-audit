// Chirp: a tiny social app with sign-up, two-step login, feed, direct messages
// and a MOCK checkout. APP_MODE=vulnerable turns on ten planted defects; every
// one is marked with "PLANTED Dxx" so a reviewer can grep for it.
import express from 'express';
import cookieParser from 'cookie-parser';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createStore, checkPassword, CATALOG } from './store.js';
import { verifyTotp } from './totp.js';
import { escapeHtml, feedPage } from './views.js';

const PUBLIC_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');
const MAX_LOGIN_FAILURES = 5;
const LOCKOUT_MS = 15 * 60 * 1000;

export const ALL_DEFECTS = ['D01', 'D02', 'D03', 'D04', 'D05', 'D06', 'D07', 'D08', 'D09', 'D10'];

// mode=fixed: no defects. mode=vulnerable: all ten, or only the subset listed
// in `defects` (used by the self-test to plant one defect at a time).
export function createApp({ mode = 'fixed', defects } = {}) {
  if (!['fixed', 'vulnerable'].includes(mode)) throw new Error(`APP_MODE must be fixed or vulnerable, got ${mode}`);
  const wanted = defects && defects.length ? defects : ALL_DEFECTS;
  for (const d of wanted) if (!ALL_DEFECTS.includes(d)) throw new Error(`unknown defect id ${d}`);
  const active = new Set(mode === 'vulnerable' ? wanted : []);
  const on = (id) => active.has(id);
  const db = createStore();
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '20kb' }));
  app.use(express.urlencoded({ extended: false, limit: '20kb' }));
  app.use(cookieParser());

  // ---------- helpers ----------
  const publicUser = (u) => ({ id: u.id, username: u.username, displayName: u.displayName });
  // PLANTED D04: the vulnerable build serialises the whole user record.
  const userJson = (u) => (on('D04') ? { ...u } : publicUser(u));

  function newSession(res, data) {
    const sid = crypto.randomBytes(24).toString('hex');
    db.sessions.set(sid, { ...data, twoFaAttempts: 0 });
    res.cookie('sid', sid, { httpOnly: true, sameSite: 'lax', path: '/' });
    return sid;
  }
  function session(req) {
    const sid = req.cookies?.sid;
    const s = sid ? db.sessions.get(sid) : undefined;
    return s ? { sid, ...s } : undefined;
  }
  function authed(req) {
    const s = session(req);
    if (!s) return undefined;
    // PLANTED D06: a session that has only passed the password step is
    // accepted everywhere, so the TOTP step can simply be skipped.
    if (s.stage !== 'full' && !on('D06')) return undefined;
    return db.userById(s.userId);
  }
  function requireAuth(req, res, next) {
    const user = authed(req);
    if (!user) return res.status(401).json({ error: 'authentication required' });
    req.user = user;
    next();
  }
  function isAdmin(req) {
    // PLANTED D05: role taken from a client-supplied header.
    if (on('D05') && req.get('x-user-role') === 'admin') return true;
    return req.user?.role === 'admin';
  }
  const encode = on('D09') ? (s) => String(s) : escapeHtml; // PLANTED D09: no output encoding

  // ---------- health ----------
  app.get('/healthz', (req, res) => res.json({ ok: true, mode, defects: [...active] }));

  // ---------- auth ----------
  app.post('/api/signup', (req, res) => {
    const { username, password, email, displayName } = req.body || {};
    if (!/^[a-z0-9_]{3,32}$/.test(username || '')) return res.status(400).json({ error: 'username must be 3-32 chars [a-z0-9_]' });
    if (typeof password !== 'string' || password.length < 10) return res.status(400).json({ error: 'password must be at least 10 characters' });
    if (typeof email !== 'string' || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return res.status(400).json({ error: 'valid email required' });
    if (db.userByName(username)) return res.status(409).json({ error: 'username taken' });
    const user = db.addUser({ username, password, email, displayName: typeof displayName === 'string' ? displayName.slice(0, 50) : username });
    res.status(201).json({
      user: publicUser(user),
      totp: { secret: user.totpSecret, otpauth: `otpauth://totp/Chirp:${user.username}?secret=${user.totpSecret}&issuer=Chirp` },
    });
  });

  app.post('/api/login', (req, res) => {
    const { username, password } = req.body || {};
    const key = `${String(username).toLowerCase()}|${req.ip}`;
    const now = Date.now();
    const rec = db.loginFailures.get(key);
    // PLANTED D08: the vulnerable build never checks the failure counter.
    if (!on('D08') && rec && rec.count >= MAX_LOGIN_FAILURES && now - rec.first < LOCKOUT_MS) {
      res.set('Retry-After', String(Math.ceil((LOCKOUT_MS - (now - rec.first)) / 1000)));
      return res.status(429).json({ error: 'too many failed attempts, try again later' });
    }
    const user = typeof username === 'string' ? db.userByName(username) : undefined;
    if (!user || typeof password !== 'string' || !checkPassword(password, user.passwordHash)) {
      const r = rec && now - rec.first < LOCKOUT_MS ? rec : { count: 0, first: now };
      r.count += 1;
      db.loginFailures.set(key, r);
      return res.status(401).json({ error: 'invalid username or password' });
    }
    db.loginFailures.delete(key);
    newSession(res, { userId: user.id, stage: 'password_ok' });
    res.json({ stage: 'totp_required' });
  });

  app.post('/api/login/2fa', (req, res) => {
    const s = session(req);
    if (!s || s.stage !== 'password_ok') return res.status(401).json({ error: 'log in with your password first' });
    const user = db.userById(s.userId);
    if (!verifyTotp(req.body?.code, user.totpSecret)) {
      const stored = db.sessions.get(s.sid);
      stored.twoFaAttempts += 1;
      if (stored.twoFaAttempts >= 5) db.sessions.delete(s.sid);
      return res.status(401).json({ error: 'invalid code' });
    }
    db.sessions.delete(s.sid); // rotate the session id on privilege change
    newSession(res, { userId: user.id, stage: 'full' });
    res.json({ stage: 'authenticated', user: publicUser(user) });
  });

  app.post('/api/logout', (req, res) => {
    const s = session(req);
    // PLANTED D07: the vulnerable build only clears the browser cookie; the
    // server-side session stays valid for anyone holding the old id.
    if (s && !on('D07')) db.sessions.delete(s.sid);
    res.clearCookie('sid', { path: '/' });
    res.json({ ok: true });
  });

  app.get('/api/me', requireAuth, (req, res) => res.json({ user: publicUser(req.user), role: req.user.role }));

  // ---------- users / feed ----------
  app.get('/api/users/:username', (req, res) => {
    const u = db.userByName(req.params.username);
    if (!u) return res.status(404).json({ error: 'not found' });
    res.json({ user: userJson(u) });
  });

  function visiblePosts(q) {
    // PLANTED D03: the public feed query forgets the visibility filter.
    let posts = on('D03') ? db.posts : db.posts.filter((p) => p.visibility === 'public');
    if (q) posts = posts.filter((p) => p.body.toLowerCase().includes(String(q).toLowerCase()));
    return [...posts].reverse();
  }

  app.get('/api/feed', (req, res) => {
    const posts = visiblePosts(req.query.q).map((p) => ({
      id: p.id, body: p.body, visibility: p.visibility, author: userJson(db.userById(p.authorId)),
    }));
    res.json({ posts });
  });

  function createPost(user, body, visibility) {
    if (typeof body !== 'string' || !body.trim() || body.length > 500) return { error: 'post body must be 1-500 characters' };
    if (!['public', 'private'].includes(visibility)) return { error: 'visibility must be public or private' };
    return { post: db.addPost(user.id, body, visibility) };
  }

  app.post('/api/posts', requireAuth, (req, res) => {
    const r = createPost(req.user, req.body?.body, req.body?.visibility || 'public');
    if (r.error) return res.status(400).json(r);
    res.status(201).json({ post: r.post });
  });

  app.get('/api/posts/mine', requireAuth, (req, res) => {
    res.json({ posts: db.posts.filter((p) => p.authorId === req.user.id) });
  });

  app.get('/feed', (req, res) => {
    const me = authed(req);
    const posts = visiblePosts(req.query.q).map((p) => ({ ...p, author: db.userById(p.authorId).username }));
    res.type('html').send(feedPage({ posts, q: req.query.q, me, encode, mode }));
  });

  app.post('/feed/post', requireAuth, (req, res) => {
    const r = createPost(req.user, req.body?.body, req.body?.visibility || 'public');
    if (r.error) return res.status(400).type('text').send(r.error);
    res.redirect(303, '/feed');
  });

  // ---------- messages ----------
  const messageJson = (m) => ({ id: m.id, from: db.userById(m.fromId).username, to: db.userById(m.toId).username, body: m.body });

  app.get('/api/messages', requireAuth, (req, res) => {
    const mine = db.messages.filter((m) => m.fromId === req.user.id || m.toId === req.user.id);
    res.json({ messages: mine.map(messageJson) });
  });

  app.post('/api/messages', requireAuth, (req, res) => {
    const to = db.userByName(req.body?.to);
    const body = req.body?.body;
    if (!to) return res.status(400).json({ error: 'unknown recipient' });
    if (typeof body !== 'string' || !body.trim() || body.length > 1000) return res.status(400).json({ error: 'message must be 1-1000 characters' });
    res.status(201).json({ message: messageJson(db.addMessage(req.user.id, to.id, body)) });
  });

  app.get('/api/messages/:id', requireAuth, (req, res) => {
    const m = db.messages.find((x) => x.id === Number(req.params.id));
    // PLANTED D01: the vulnerable build skips the participant check (IDOR).
    if (!m || (!on('D01') && m.fromId !== req.user.id && m.toId !== req.user.id)) return res.status(404).json({ error: 'not found' });
    res.json({ message: messageJson(m) });
  });

  // ---------- mock checkout (no real payment provider) ----------
  app.get('/api/catalog', (req, res) => res.json({ items: CATALOG }));

  app.post('/api/checkout', requireAuth, (req, res) => {
    const items = req.body?.items;
    if (!Array.isArray(items) || items.length === 0 || items.length > 10) return res.status(400).json({ error: 'items must be a non-empty array' });
    const lines = [];
    for (const it of items) {
      const product = CATALOG.find((c) => c.sku === it?.sku);
      const qty = Number(it?.qty);
      if (!product) return res.status(400).json({ error: `unknown sku ${it?.sku}` });
      if (!Number.isInteger(qty) || qty < 1 || qty > 10) return res.status(400).json({ error: 'qty must be an integer 1-10' });
      // PLANTED D10: the vulnerable build trusts the unit price sent by the client.
      const unitCents = on('D10') && Number.isFinite(Number(it.unitCents)) ? Number(it.unitCents) : product.priceCents;
      lines.push({ sku: product.sku, qty, unitCents });
    }
    if (req.body?.paymentMethod !== 'mock_card_ok') return res.status(402).json({ error: 'mock payment declined' });
    const total = lines.reduce((sum, l) => sum + l.unitCents * l.qty, 0);
    res.status(201).json({ order: db.addOrder(req.user.id, lines, total) });
  });

  app.get('/api/orders', requireAuth, (req, res) => res.json({ orders: db.orders.filter((o) => o.userId === req.user.id) }));

  app.get('/api/orders/:id', requireAuth, (req, res) => {
    const o = db.orders.find((x) => x.id === Number(req.params.id));
    // PLANTED D02: the vulnerable build skips the ownership check (IDOR).
    if (!o || (!on('D02') && o.userId !== req.user.id)) return res.status(404).json({ error: 'not found' });
    res.json({ order: o });
  });

  // ---------- admin ----------
  app.get('/api/admin/users', requireAuth, (req, res) => {
    if (!isAdmin(req)) return res.status(403).json({ error: 'admin only' });
    res.json({ users: db.users.map((u) => ({ ...publicUser(u), email: u.email, role: u.role })) });
  });

  // ---------- static pages ----------
  app.get('/', (req, res) => res.redirect('/feed'));
  for (const page of ['signup', 'login', '2fa', 'messages', 'checkout']) {
    app.get(`/${page}`, (req, res) => res.sendFile(path.join(PUBLIC_DIR, `${page}.html`)));
  }
  app.use(express.static(PUBLIC_DIR, { index: false }));

  app.use((err, req, res, next) => { // eslint-disable-line no-unused-vars
    res.status(err.status || 500).json({ error: err.type === 'entity.parse.failed' ? 'invalid JSON' : 'server error' });
  });
  return app;
}
