import { el, api, badge, table, section, summary, runTool, fmtDateTime } from './common.js';
import { renderResults as blacklistResults } from './blacklist.js';

const form = document.querySelector('#hdr-form');
const out = document.querySelector('#out');

const RESULT_STATUS = {
  pass: 'ok', fail: 'fail', permerror: 'fail', softfail: 'warn', temperror: 'warn', neutral: 'warn', policy: 'warn',
};
const resultBadge = (r) => (r ? badge(RESULT_STATUS[r] ?? 'info', r) : '—');

function fmtDelay(s) {
  if (s == null) return '';
  const neg = s < 0;
  let a = Math.abs(s);
  let txt;
  if (a < 60) txt = `${a} s`;
  else if (a < 3600) txt = `${Math.floor(a / 60)} min ${a % 60} s`;
  else txt = `${Math.floor(a / 3600)} h ${Math.floor((a % 3600) / 60)} min`;
  return neg ? `-${txt}` : txt;
}

const DETAILS = {
  hops: (hops) => table(['#', 'Da', 'A', 'Protocollo', 'Data', 'Ritardo'], hops.map((h) => el('tr', { class: h.delay_s > 300 ? 'diff' : null },
    el('td', {}, h.n),
    el('td', { class: 'mono' },
      h.from ?? '',
      h.rdns && el('div', { class: 'muted' }, h.rdns),
      h.ip && el('div', {}, h.ip, ' ', h.private ? badge('info', 'privato') : null)),
    el('td', { class: 'mono' }, h.by ?? ''),
    el('td', {},
      h.with ?? '',
      h.encrypted ? el('div', {}, badge('ok', h.tls || 'TLS')) : (h.with ? el('div', {}, badge('warn', 'in chiaro?')) : null),
      h.cipher && el('div', { class: 'muted' }, el('small', {}, h.cipher))),
    el('td', {}, h.time ? fmtDateTime(h.time) : el('span', { class: 'muted' }, 'n/d')),
    el('td', {}, h.delay_s > 300 ? badge('warn', fmtDelay(h.delay_s)) : fmtDelay(h.delay_s))))),

  auth: (d) => [
    d.auth.map((a) => el('details', { class: 'more', open: a.index === 0 },
      el('summary', {}, `${a.header}${a.authserv_id ? ' — ' + a.authserv_id : ''}${a.index === 0 ? ' (il più recente)' : ''}`),
      table(['Metodo', 'Esito', 'Proprietà', 'Commento'], a.results.map((r) => el('tr', {},
        el('td', {}, r.method), el('td', {}, resultBadge(r.result)),
        el('td', { class: 'mono' }, Object.entries(r.props ?? {}).map(([k, v]) => el('div', {}, `${k}=${v}`))),
        el('td', {}, el('small', {}, r.comment ?? ''))))))),
    d.dkim.length > 0 && el('h3', {}, 'Firme DKIM'),
    d.dkim.length > 0 && table(['Dominio (d=)', 'Selettore (s=)', 'Algoritmo', 'Allineata', 'Esito', 'Header firmati'], d.dkim.map((k) => el('tr', {},
      el('td', { class: 'mono' }, k.d), el('td', { class: 'mono' }, k.s), el('td', {}, k.a ?? ''),
      el('td', {}, badge(k.aligned ? 'ok' : 'info', k.aligned ? 'sì' : 'no')),
      el('td', {}, resultBadge(k.result)),
      el('td', { class: 'mono' }, el('small', {}, (k.h ?? []).join(', ')))))),
  ],

  spam: (fields) => el('details', { class: 'more' }, el('summary', {}, 'Header antispam'),
    el('dl', { class: 'kv' }, fields.map((f) => [el('dt', {}, f.name), el('dd', {}, f.value)]))),

  blacklist: blacklistResults,
};

function renderAnalysis(a) {
  const s = a.summary;
  const rows = [
    ['From', s.from], ['To', s.to], ['Cc', s.cc], ['Oggetto', s.subject], ['Data', s.date],
    ['Message-ID', s.message_id], ['Return-Path', s.return_path], ['Reply-To', s.reply_to], ['Client', s.mailer],
    ['IP di origine', a.origin_ip],
  ].filter(([, v]) => v);
  return [
    el('section', { class: 'card' },
      el('div', { class: 'card-head' }, el('h2', {}, s.subject || '(senza oggetto)'), el('span', { class: 'meta' }, `${a.fields} header`)),
      el('dl', { class: 'kv' }, rows.map(([k, v]) => [el('dt', {}, k), el('dd', {}, v)]))),
    summary(a.sections),
    a.sections.map((sec) => section(sec, DETAILS)),
  ];
}

form.addEventListener('submit', (e) => {
  e.preventDefault();
  const body = { headers: form.headers.value, blacklist: form.blacklist.checked };
  runTool(form, out, 'Analisi in corso…', async () => renderAnalysis(await api('/api/headers', {}, body)));
});
