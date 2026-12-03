// Shared helpers for the static pages.
async function postJson(url, body) {
  const err = document.querySelector('[data-testid=error]');
  if (err) err.textContent = '';
  const r = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) {
    if (r.status === 401 && url !== '/api/login' && url !== '/api/login/2fa') {
      location.href = '/login';
      return null;
    }
    if (err) err.textContent = data.error || `request failed (${r.status})`;
    return null;
  }
  return data;
}

function form(id, url, onOk) {
  document.getElementById(id).addEventListener('submit', async (e) => {
    e.preventDefault();
    const data = await postJson(url, Object.fromEntries(new FormData(e.target)));
    if (data) onOk(data);
  });
}
