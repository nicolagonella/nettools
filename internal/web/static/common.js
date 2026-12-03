// Navigation, rendered into <nav id="nav"> of every page. Single source of truth:
// a new tool only needs an entry here and its own page.
export const TOOLS = [
  ['DNS', [['./', 'DNS'], ['zone.html', 'Zona'], ['propagation.html', 'Propagazione'], ['whois.html', 'Whois']]],
  ['Posta', [['mail.html', 'Posta'], ['blacklist.html', 'Blacklist'], ['headers.html', 'Header'], ['records.html', 'Record']]],
  ['Rete', [['tls.html', 'TLS'], ['http.html', 'HTTP'], ['ports.html', 'Porte']]],
  ['Utilità', [['subnet.html', 'Subnet'], ['decode.html', 'Decoder'], ['ip.html', 'Il mio IP']]],
];

function renderNav() {
  const nav = document.querySelector('#nav');
  if (!nav) return;
  const page = location.pathname.split('/').pop() || './';
  nav.replaceChildren(...TOOLS.map(([group, items]) => el('span', { class: 'nav-group' },
    el('span', { class: 'nav-label' }, group),
    items.map(([href, label]) => el('a', { href, class: href === page || (href === './' && page === 'index.html') ? 'active' : null }, label)))));
}

export const STATUS_LABEL = { ok: 'OK', warn: 'Attenzione', fail: 'Errore', info: 'Info' };

// el('div', {class: 'x', onclick: fn}, child, 'text', [children...])
export function el(tag, attrs = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') n.className = v;
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat(Infinity)) {
    if (c == null || c === false) continue;
    n.append(c instanceof Node ? c : String(c));
  }
  return n;
}

export function badge(status, text) {
  return el('span', { class: `badge ${status}` }, text ?? STATUS_LABEL[status] ?? status);
}

// GET with query parameters; with `body` it POSTs it as JSON instead.
export async function api(path, params = {}, body) {
  const url = new URL(path, location.origin);
  for (const [k, v] of Object.entries(params)) {
    if (v !== '' && v != null) url.searchParams.set(k, v);
  }
  const init = { headers: { Accept: 'application/json' } };
  if (body !== undefined) {
    init.method = 'POST';
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const res = await fetch(url, init);
  let data;
  try {
    data = await res.json();
  } catch {
    // Typically Cloudflare Access redirecting to its login page.
    throw new Error(`Risposta non valida (HTTP ${res.status}). Sessione scaduta? Ricarica la pagina.`);
  }
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

// Keeps the form state in the URL so results can be bookmarked and shared.
export function syncQuery(params) {
  const u = new URL(location.href);
  u.search = '';
  for (const [k, v] of Object.entries(params)) {
    if (v !== '' && v != null && v !== false) u.searchParams.set(k, v);
  }
  history.replaceState(null, '', u);
}

// Fills form fields from the URL; returns true if `key` was present.
export function loadQuery(form, key) {
  const q = new URLSearchParams(location.search);
  for (const [k, v] of q) {
    const f = form.elements[k];
    if (!f) continue;
    if (f.type === 'checkbox') f.checked = v !== '0';
    else f.value = v;
  }
  return q.has(key);
}

export function table(headers, rows) {
  return el('div', { class: 'table-scroll' },
    el('table', {},
      el('thead', {}, el('tr', {}, headers.map((h) => el('th', {}, h)))),
      el('tbody', {}, rows)));
}

export const fmtDate = (s) => new Date(s).toLocaleDateString('it-IT');
export const fmtDateTime = (s) => new Date(s).toLocaleString('it-IT');

// Renders a report.Section (see internal/report). `details` maps section IDs
// to renderers for the section-specific Details payload.
export function section(s, details = {}) {
  const render = details[s.id];
  return el('section', { class: 'card', id: `sec-${s.id}` },
    el('div', { class: 'card-head' }, el('h2', {}, s.title), badge(s.status)),
    s.records?.map((r) => el('pre', {}, r)),
    s.findings.length && el('ul', { class: 'findings' }, s.findings.map((f) => el('li', { class: f.status }, f.message))),
    render && s.details && render(s.details));
}

// Clickable overview of the sections with their status.
export function summary(sections) {
  return el('div', { class: 'summary' }, sections.map((s) => el('a', { href: `#sec-${s.id}` }, s.title, badge(s.status))));
}

// Standard submit flow: disables the button, shows `waiting`, calls run()
// and puts the returned nodes (or the error) into out.
export async function runTool(form, out, waiting, run) {
  const btn = form.querySelector('button[type=submit]');
  if (btn) btn.disabled = true;
  out.replaceChildren(el('p', { class: 'loading' }, waiting));
  try {
    const nodes = await run();
    out.replaceChildren(...[nodes].flat(Infinity).filter(Boolean));
  } catch (err) {
    out.replaceChildren(el('p', { class: 'error gameover' }, err.message));
  } finally {
    if (btn) btn.disabled = false;
  }
}

renderNav();
renderFooter();

// Arcade-style footer, added to every page.
function renderFooter() {
  if (document.querySelector('footer.bottom')) return;
  document.body.append(el('footer', { class: 'bottom' }, el('div', { class: 'wrap' },
    el('span', {}, 'peresempio · strumenti per sistemisti'),
    el('span', { class: 'coin' }, 'insert coin'),
    el('span', {}, '1P ready · credit 99'))));
}
