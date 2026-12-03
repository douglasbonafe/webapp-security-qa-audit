// In-memory store with deterministic seed data. Restarting the server resets it.
import crypto from 'node:crypto';
import { TEST_TOTP_SECRET } from './totp.js';

export function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(password, salt, 32).toString('hex');
  return `scrypt$${salt}$${hash}`;
}

export function checkPassword(password, stored) {
  const [, salt, hash] = stored.split('$');
  const candidate = crypto.scryptSync(password, salt, 32);
  return crypto.timingSafeEqual(candidate, Buffer.from(hash, 'hex'));
}

export const SEED_USERS = [
  { username: 'alice', password: 'alice-Passw0rd!', email: 'alice@example.test', displayName: 'Alice', role: 'user' },
  { username: 'bob', password: 'bob-Passw0rd!', email: 'bob@example.test', displayName: 'Bob', role: 'user' },
  { username: 'carol', password: 'carol-Passw0rd!', email: 'carol@example.test', displayName: 'Carol', role: 'user' },
  { username: 'dave', password: 'dave-Passw0rd!', email: 'dave@example.test', displayName: 'Dave', role: 'user' },
  { username: 'admin', password: 'admin-Passw0rd!', email: 'admin@example.test', displayName: 'Admin', role: 'admin' },
];

export const CATALOG = [
  { sku: 'PRO-MONTH', name: 'Chirp Pro (1 month)', priceCents: 900 },
  { sku: 'PRO-YEAR', name: 'Chirp Pro (12 months)', priceCents: 9000 },
  { sku: 'TIP-5', name: 'Tip a creator', priceCents: 500 },
];

export function createStore() {
  const db = {
    users: [], posts: [], messages: [], orders: [],
    sessions: new Map(),
    loginFailures: new Map(),
    seq: { user: 0, post: 0, message: 0, order: 0 },
  };

  db.addUser = ({ username, password, email, displayName, role = 'user' }) => {
    const user = {
      id: ++db.seq.user, username, email, displayName: displayName || username, role,
      passwordHash: hashPassword(password), totpSecret: TEST_TOTP_SECRET,
    };
    db.users.push(user);
    return user;
  };
  db.addPost = (authorId, body, visibility) => {
    const post = { id: ++db.seq.post, authorId, body, visibility, createdAt: `seed-${db.seq.post}` };
    db.posts.push(post);
    return post;
  };
  db.addMessage = (fromId, toId, body) => {
    const m = { id: ++db.seq.message, fromId, toId, body };
    db.messages.push(m);
    return m;
  };
  db.addOrder = (userId, lines, totalCents) => {
    const o = { id: ++db.seq.order, userId, lines, totalCents, currency: 'usd', status: 'paid', payment: 'mock' };
    db.orders.push(o);
    return o;
  };
  db.userByName = (name) => db.users.find((u) => u.username === name);
  db.userById = (id) => db.users.find((u) => u.id === id);

  // Seed (ids are deterministic: users 1-5, posts 1-3, messages 1-2, order 1).
  for (const u of SEED_USERS) db.addUser(u);
  const [alice, bob, carol] = ['alice', 'bob', 'carol'].map(db.userByName);
  db.addPost(alice.id, 'Hello Chirp, first public post.', 'public');
  db.addPost(alice.id, 'PRIVATE: my new phone number is 555-0100', 'private');
  db.addPost(bob.id, 'Bob here, public post.', 'public');
  db.addMessage(alice.id, carol.id, 'Carol, the door code is 4471. Do not share.');
  db.addMessage(carol.id, alice.id, 'Thanks Alice, got it.');
  db.addOrder(alice.id, [{ sku: 'PRO-YEAR', qty: 1, unitCents: 9000 }], 9000);
  void bob;
  return db;
}
