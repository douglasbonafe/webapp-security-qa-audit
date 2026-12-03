// Server-rendered HTML for the feed page. The `encode` function is passed in
// by app.js so the vulnerable build can skip output encoding (planted D09).

export function escapeHtml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function layout(title, body, mode) {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>${escapeHtml(title)} - Chirp</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="/style.css"></head>
<body><header><a href="/feed"><strong>Chirp</strong></a>
<nav><a href="/feed">Feed</a> <a href="/messages">Messages</a> <a href="/checkout">Checkout</a>
<a href="/signup">Sign up</a> <a href="/login">Log in</a></nav>
<span class="mode" data-testid="mode">build: ${escapeHtml(mode)}</span></header>
<main>${body}</main></body></html>`;
}

export function feedPage({ posts, q, me, encode, mode }) {
  const items = posts.map((p) => `<li class="post" data-testid="post" data-post-id="${p.id}">
  <span class="author">@${escapeHtml(p.author)}</span>
  <div class="body">${encode(p.body)}</div></li>`).join('\n');
  const compose = me
    ? `<form id="compose" method="post" action="/feed/post">
  <label>New post <textarea name="body" data-testid="compose-body" required></textarea></label>
  <label>Visibility <select name="visibility" data-testid="compose-visibility">
    <option value="public">public</option><option value="private">private</option></select></label>
  <button type="submit" data-testid="compose-submit">Post</button></form>
  <p>Logged in as <strong data-testid="whoami">@${escapeHtml(me.username)}</strong>
  <button id="logout" data-testid="logout">Log out</button></p>
  <script>document.getElementById('logout').onclick = async () => {
    await fetch('/api/logout', { method: 'POST' }); location.href = '/login'; };</script>`
    : '<p><a href="/login">Log in</a> to post.</p>';
  const search = q ? `<p data-testid="search-echo">Results for: ${encode(q)}</p>` : '';
  return layout('Feed', `<h1>Feed</h1>${compose}
<form method="get" action="/feed"><input name="q" placeholder="Search posts" data-testid="search"><button>Search</button></form>
${search}<ul id="posts">${items}</ul>`, mode);
}
