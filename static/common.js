const $ = id => document.getElementById(id);
let csrf = '';

async function api(path, data) {
  const form = data instanceof FormData;
  const res = await fetch('/api/' + path, {
    method: data ? 'POST' : 'GET',
    headers: {'X-CSRF': csrf, ...(data && !form ? {'Content-Type': 'application/json'} : {})},
    body: data && (form ? data : JSON.stringify(data))
  });
  const out = await res.json().catch(() => ({}));
  if (res.status === 401 && csrf) location.reload();
  if (!res.ok) throw new Error(out.error || 'The request failed. Sign in again or retry.');
  return out;
}

const say = text => { $('msg').textContent = text; };
const fields = form => Object.fromEntries(new FormData(form));

async function run(fn) {
  say('');
  try { await fn(); } catch (err) { say(err.message); }
}

function onSubmit(id, fn) {
  $(id).addEventListener('submit', e => { e.preventDefault(); run(() => fn(e.target)); });
}

