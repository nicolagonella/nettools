import { el, api, badge, syncQuery, loadQuery, table } from './common.js';

// Resolvers used by "Confronta resolver" (must match the <select> options).
const RESOLVERS = [
  ['local', 'Locale'], ['1.1.1.1', 'Cloudflare'], ['8.8.8.8', 'Google'],
  ['9.9.9.9', 'Quad9'], ['208.67.222.222', 'OpenDNS'],
];

const form = document.querySelector('#dns-form');
const out = document.querySelector('#out');
const customWrap = document.querySelector('#custom-wrap');

const toggleCustom = () => { customWrap.hidden = form.server.value !== 'custom'; };
form.server.addEventListener('change', toggleCustom);

function rcodeBadge(r) {
  if (r.rcode === 'NOERROR') return badge(r.answer.length ? 'ok' : 'info', r.answer.length ? 'NOERROR' : 'NOERROR, vuoto');
  return badge(r.rcode === 'NXDOMAIN' ? 'warn' : 'fail', r.rcode);
}

function recordRows(records) {
  return records.map((a) => el('tr', {},
    el('td', { class: 'mono' }, a.name), el('td', {}, a.type), el('td', {}, a.ttl), el('td', { class: 'mono' }, a.data)));
}

function renderResults(d, all) {
  const frag = [el('p', { class: 'muted' }, `${d.name} @ ${d.server}`)];
  const empty = [];
  for (const it of d.results) {
    if (it.error) {
      frag.push(el('div', { class: 'card' }, el('div', { class: 'card-head' }, el('h3', {}, it.type), badge('fail', 'errore')), el('p', { class: 'error' }, it.error)));
      continue;
    }
    const r = it.result;
    if (all && r.rcode === 'NOERROR' && r.answer.length === 0) { empty.push(it.type); continue; }
    frag.push(el('div', { class: 'card' },
      el('div', { class: 'card-head' },
        el('h3', {}, it.type), rcodeBadge(r), r.ad && badge('ok', 'DNSSEC'),
        el('span', { class: 'meta' }, `${r.rtt_ms} ms`)),
      r.answer.length
        ? table(['Nome', 'Tipo', 'TTL', 'Valore'], recordRows(r.answer))
        : el('p', { class: 'muted' }, 'Nessun record.'),
      r.authority?.length && el('details', { class: 'more' }, el('summary', {}, 'Sezione authority'),
        table(['Nome', 'Tipo', 'TTL', 'Valore'], recordRows(r.authority)))));
  }
  if (empty.length) frag.push(el('p', { class: 'muted' }, `Nessun record: ${empty.join(', ')}`));
  return frag;
}

function renderCompare(name, all) {
  const ok = all.find((x) => x.d);
  if (!ok) return [el('p', { class: 'error' }, all[0].err.message)];
  const types = ok.d.results.map((r) => r.type);
  const cell = (x, type) => {
    if (x.err) return x.err.message;
    const it = x.d.results.find((r) => r.type === type);
    if (!it || it.error) return it?.error ?? '';
    const r = it.result;
    const vals = r.answer.filter((a) => a.type === type).map((a) => a.data).sort();
    return vals.length ? vals.join('\n') : r.rcode === 'NOERROR' ? '—' : r.rcode;
  };
  const rows = types.map((type) => {
    const cells = all.map((x) => cell(x, type));
    const diff = new Set(cells).size > 1;
    return el('tr', { class: diff ? 'diff' : null },
      el('th', {}, type), cells.map((c) => el('td', { class: 'mono' }, el('pre', {}, c))));
  });
  return [
    el('p', { class: 'muted' }, `${name}: le righe evidenziate differiscono tra resolver (i TTL non sono confrontati).`),
    el('div', { class: 'card' }, table(['', ...all.map((x) => x.label)], rows)),
  ];
}

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  const name = form.q.value.trim();
  const type = form.type.value;
  const server = form.server.value;
  syncQuery({ q: name, type, server: server === 'local' ? '' : server, custom: server === 'custom' ? form.custom.value : '' });

  const btn = form.querySelector('button');
  btn.disabled = true;
  out.replaceChildren(el('p', { class: 'loading' }, 'Interrogo…'));
  try {
    if (server === 'compare') {
      // One request for all resolvers: the server rate-limits per submission.
      const r = await api('/api/dns', { name, type, server: 'compare' });
      const label = new Map(RESOLVERS);
      const all = r.compare.map((c) => ({ label: label.get(c.id) ?? c.id, d: c }));
      out.replaceChildren(...renderCompare(name, all));
    } else {
      const d = await api('/api/dns', { name, type, server: server === 'custom' ? form.custom.value : server });
      out.replaceChildren(...renderResults(d, type === 'ALL'));
    }
  } catch (err) {
    out.replaceChildren(el('p', { class: 'error gameover' }, err.message));
  } finally {
    btn.disabled = false;
  }
});

if (loadQuery(form, 'q')) {
  toggleCustom();
  form.requestSubmit();
}
