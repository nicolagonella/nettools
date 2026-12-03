import { el, api, badge, syncQuery, loadQuery, table, fmtDate, fmtDateTime, section, summary, runTool } from './common.js';

const form = document.querySelector('#tls-form');
const out = document.querySelector('#out');

const kv = (pairs) => el('dl', { class: 'kv' },
  pairs.filter(([, v]) => v !== '' && v != null).map(([k, v]) => [el('dt', {}, k), el('dd', {}, v)]));

const DETAILS = {
  cert: (d) => [
    kv([
      ['Soggetto', d.leaf.subject],
      ['Nomi (SAN)', (d.leaf.sans || []).join(', ')],
      ['Emittente', d.leaf.issuer],
      ['Valido dal', fmtDateTime(d.leaf.not_before)],
      ['Valido fino al', `${fmtDateTime(d.leaf.not_after)} (${d.days_left < 0 ? 'scaduto' : `${d.days_left} giorni`})`],
      ['Chiave', d.leaf.key],
      ['Firma', d.leaf.sig_alg],
      ['Seriale', d.leaf.serial],
      ['SHA-256', d.leaf.sha256],
    ]),
    el('h3', { class: 'sub' }, 'Catena inviata dal server'),
    table(['#', 'Soggetto', 'Emittente', 'Scadenza', 'Chiave', 'Firma'], d.chain.map((c, i) => el('tr', {},
      el('td', {}, i), el('td', { class: 'mono' }, c.subject, c.self_signed && el('div', {}, badge('info', 'autofirmato'))),
      el('td', { class: 'mono' }, c.issuer), el('td', { class: 'nowrap' }, fmtDate(c.not_after)),
      el('td', {}, c.key), el('td', {}, c.sig_alg)))),
    d.verified?.length && el('details', { class: 'more' }, el('summary', {}, 'Percorso di fiducia verificato'),
      el('ol', {}, d.verified.map((v) => el('li', { class: 'mono' }, v)))),
    d.verify_error && el('details', { class: 'more' }, el('summary', {}, 'Errore di verifica'), el('pre', {}, d.verify_error)),
  ],

  protocols: (rows) => [
    table(['Versione', 'Supportato', 'Cifrario negoziato', 'Note'], rows.map((r) => el('tr', { class: r.supported ? null : 'dim' },
      el('td', { class: 'nowrap' }, r.version),
      el('td', {}, r.supported == null ? badge('warn', 'errore') : r.supported ? badge(r.version.match(/1\.[01]$/) ? 'warn' : 'ok', 'sì') : badge('info', 'no')),
      el('td', { class: 'mono' }, r.cipher ?? '', r.insecure_cipher && el('div', {}, badge('warn', 'debole'))),
      el('td', {}, r.error ?? '', el('small', {}, ` ${r.ms} ms`))))),
    el('p', { class: 'note' }, 'Il test dei cifrari è fatto dal punto di vista del client TLS di Go: viene mostrato il cifrario scelto dal server per ogni versione, non l\'elenco completo di quelli accettati.'),
  ],

  extra: (d) => kv([
    ['Versione', d.version],
    ['Cifrario', d.cipher],
    ['Scambio chiavi', d.group],
    ['ALPN', d.alpn || '—'],
    ['OCSP stapling', d.ocsp ? `sì (${d.ocsp_size} byte)` : 'no'],
    ['Handshake', `${d.ms} ms`],
  ]),
};

function render(r) {
  const plain = r.starttls === 'none';
  return [
    el('div', { class: 'card-head' },
      el('h2', {}, `${r.host}:${r.port}`),
      badge('info', plain ? 'TLS diretto' : `STARTTLS ${r.starttls.toUpperCase()}`),
      el('span', { class: 'meta' }, `${r.ip} · ${(r.duration_ms / 1000).toFixed(1)} s`)),
    r.note && el('p', { class: 'muted' }, r.note),
    summary(r.sections),
    r.sections.map((s) => section(s, DETAILS)),
  ];
}

form.addEventListener('submit', (e) => {
  e.preventDefault();
  const params = { host: form.host.value.trim(), port: form.port.value.trim(), starttls: form.starttls.value };
  syncQuery({ ...params, starttls: params.starttls === 'auto' ? '' : params.starttls, port: params.port === '443' ? '' : params.port });
  runTool(form, out, 'Analisi in corso… (fino a 25 secondi)', async () => render(await api('/api/tls', params)));
});

if (loadQuery(form, 'host')) form.requestSubmit();
