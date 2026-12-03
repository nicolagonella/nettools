import { el, api, badge, syncQuery, loadQuery, table, section, summary, runTool } from './common.js';

const form = document.querySelector('#http-form');
const out = document.querySelector('#out');

const yesNo = (v, bad = 'warn') => badge(v ? 'ok' : bad, v ? 'sì' : 'no');

function statusBadge(code) {
  if (!code) return badge('fail', 'errore');
  const st = code < 300 ? 'ok' : code < 400 ? 'info' : code < 500 ? 'warn' : 'fail';
  return badge(st, String(code));
}

const DETAILS = {
  cookies: (cs) => table(['Host', 'Nome', 'Secure', 'HttpOnly', 'SameSite', 'Scadenza'], cs.map((c) => el('tr', {},
    el('td', { class: 'mono' }, c.host), el('td', { class: 'mono' }, c.name),
    el('td', {}, yesNo(c.secure)), el('td', {}, yesNo(c.httponly, 'info')),
    el('td', {}, c.samesite ? badge(c.samesite === 'None' ? 'info' : 'ok', c.samesite) : badge('info', '—')),
    el('td', { class: 'mono' }, c.expires ?? 'sessione')))),
};

function hopsCard(r) {
  return el('section', { class: 'card', id: 'sec-hops' },
    el('div', { class: 'card-head' }, el('h2', {}, 'Percorso'),
      el('span', { class: 'meta' }, `${r.hops.length} richieste · ${(r.duration_ms / 1000).toFixed(1)} s`)),
    table(['#', 'URL', 'Stato', 'Protocollo', 'IP', 'Server', 'Tempo'], r.hops.map((h, i) => el('tr', {},
      el('td', {}, i + 1),
      el('td', { class: 'mono' }, h.url,
        h.location && el('div', {}, el('small', {}, `→ ${h.location}`)),
        h.error && el('div', { class: 'error' }, h.error)),
      el('td', {}, statusBadge(h.status), h.insecure && el('div', {}, badge('warn', 'cert. ignorato'))),
      el('td', { class: 'nowrap' }, h.proto ?? '', h.tls && el('div', {}, el('small', {}, h.tls))),
      el('td', { class: 'mono' }, h.remote_ip ?? ''),
      el('td', { class: 'mono' }, h.server ?? ''),
      el('td', { class: 'nowrap' }, `${h.ms} ms`)))));
}

function headersCard(r) {
  if (!r.headers?.length) return null;
  return el('section', { class: 'card', id: 'sec-headers' },
    el('div', { class: 'card-head' }, el('h2', {}, 'Header della risposta finale'),
      el('span', { class: 'meta' }, `corpo letto: ${(r.body_bytes / 1024).toFixed(1)} KB${r.body_truncated ? ' (troncato)' : ''}`)),
    table(['Nome', 'Valore'], r.headers.map((h) => el('tr', {},
      el('td', { class: 'mono nowrap' }, h.name), el('td', { class: 'mono' }, h.value)))));
}

function render(r) {
  return [
    el('div', { class: 'card-head' },
      el('h2', {}, r.final_url || r.url),
      r.status ? statusBadge(r.status) : badge('fail', 'nessuna risposta'),
      r.insecure_tls && badge('fail', 'certificato non valido'),
      el('span', { class: 'meta' }, `${(r.duration_ms / 1000).toFixed(1)} s`)),
    r.final_url && r.final_url !== r.url && el('p', { class: 'muted' }, `Richiesto: ${r.url}`),
    summary(r.sections),
    hopsCard(r),
    r.sections.map((s) => section(s, DETAILS)),
    headersCard(r),
  ];
}

form.addEventListener('submit', (e) => {
  e.preventDefault();
  const url = form.url.value.trim();
  syncQuery({ url });
  runTool(form, out, 'Richiesta in corso…', async () => render(await api('/api/http', { url })));
});

if (loadQuery(form, 'url')) form.requestSubmit();
