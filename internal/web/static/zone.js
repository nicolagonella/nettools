import { el, api, badge, syncQuery, loadQuery, table, fmtDateTime, section, summary, runTool } from './common.js';

const form = document.querySelector('#zone-form');
const out = document.querySelector('#out');

const yesNo = (v, okWhenTrue = true) => badge(v === okWhenTrue ? 'ok' : 'warn', v ? 'sì' : 'no');
const ms = (v) => (v || v === 0 ? `${v} ms` : '');

// Most frequent value of a list (used to highlight divergent SOA serials).
function majority(values) {
  const count = new Map();
  for (const v of values) count.set(v, (count.get(v) || 0) + 1);
  let best = null;
  let n = 0;
  for (const [v, c] of count) if (c > n) { best = v; n = c; }
  return best;
}

const DETAILS = {
  delega: (hosts) => table(['Name server', 'Nel padre', 'Nella zona', 'Glue', 'Indirizzi'], hosts.map((h) => el('tr', { class: h.in_parent && h.in_zone ? null : 'diff' },
    el('td', { class: 'mono' }, h.host),
    el('td', {}, yesNo(h.in_parent)),
    el('td', {}, yesNo(h.in_zone)),
    el('td', { class: 'mono' }, (h.glue || []).join(' ') || '—'),
    el('td', { class: 'mono' }, h.addrs.length ? h.addrs.map((a, i) => [i ? el('br') : null, a]) : '—')))),

  server: (probes) => table(['Name server', 'IP', 'Risposta', 'Ricorsione', 'RTT'], probes.map((p) => el('tr', {},
    el('td', { class: 'mono' }, p.host),
    el('td', { class: 'mono' }, p.ip),
    el('td', {}, p.skipped ? el('span', { class: 'muted' }, p.skipped)
      : p.error ? [badge('fail', p.rcode || 'errore'), ' ', el('small', {}, p.error)]
        : badge('ok', 'autoritativa')),
    el('td', {}, p.skipped || (p.error && !p.rcode) ? '' : p.recursion ? badge('warn', 'aperta') : badge('ok', 'no')),
    el('td', {}, p.skipped || (p.error && !p.rcode) ? '' : ms(p.rtt_ms))))),

  soa: (rows) => {
    const main = majority(rows.map((r) => r.serial));
    return table(['Name server', 'IP', 'Seriale', 'RTT'], rows.map((r) => el('tr', { class: r.serial === main ? null : 'diff' },
      el('td', { class: 'mono' }, r.host), el('td', { class: 'mono' }, r.ip),
      el('td', { class: 'mono' }, r.serial), el('td', {}, ms(r.rtt_ms)))));
  },

  axfr: (rows) => rows.length > 0 && table(['Name server', 'IP', 'AXFR'], rows.map((r) => el('tr', { class: r.open ? 'diff' : null },
    el('td', { class: 'mono' }, r.host), el('td', { class: 'mono' }, r.ip),
    el('td', {}, badge(r.open ? 'fail' : 'ok', r.open ? 'aperto' : 'rifiutato'), ' ', el('small', { class: 'muted' }, r.result))))),

  dnssec: (d) => {
    const parts = [];
    if (d.ds.length) {
      parts.push(el('h3', {}, 'DS nella zona padre'), table(['Key tag', 'Algoritmo', 'Digest', 'Corrisponde'], d.ds.map((x) => el('tr', { class: x.match ? null : 'diff' },
        el('td', { class: 'mono' }, x.key_tag), el('td', {}, x.algorithm), el('td', {}, x.digest_type), el('td', {}, yesNo(x.match))))));
    }
    if (d.keys.length) {
      parts.push(el('h3', {}, 'DNSKEY'), table(['Key tag', 'Ruolo', 'Flag', 'Algoritmo', 'Bit RSA'], d.keys.map((k) => el('tr', {},
        el('td', { class: 'mono' }, k.key_tag), el('td', {}, k.role), el('td', { class: 'mono' }, k.flags),
        el('td', {}, k.algorithm), el('td', {}, k.bits || '—')))));
    }
    if (d.sigs.length) {
      parts.push(el('h3', {}, 'Firme RRSIG'), table(['Tipo', 'Key tag', 'Algoritmo', 'Inizio', 'Scadenza', 'Verifica'], d.sigs.map((s) => el('tr', { class: s.valid ? null : 'diff' },
        el('td', {}, s.covered), el('td', { class: 'mono' }, s.key_tag), el('td', {}, s.algorithm),
        el('td', {}, fmtDateTime(s.inception)), el('td', {}, fmtDateTime(s.expiration)),
        el('td', {}, s.valid ? badge('ok', 'valida') : [badge('fail', 'non valida'), ' ', el('small', {}, s.error)])))));
    }
    if (d.denial) parts.push(el('p', {}, 'Negazione di esistenza: ', el('code', {}, d.denial)));
    if (d.server) parts.push(el('p', { class: 'muted' }, `Chiavi e firme lette da ${d.server}.`));
    return parts.length > 0 && el('div', {}, parts);
  },
};

function renderReport(r) {
  return [
    el('div', { class: 'card-head' },
      el('h2', {}, r.zone),
      r.parent_zone && el('span', { class: 'muted' }, `zona padre: ${r.parent_zone}`),
      el('span', { class: 'meta' }, `${(r.duration_ms / 1000).toFixed(1)} s`)),
    summary(r.sections),
    r.sections.map((s) => section(s, DETAILS)),
  ];
}

form.addEventListener('submit', (e) => {
  e.preventDefault();
  const domain = form.domain.value.trim();
  syncQuery({ domain });
  runTool(form, out, 'Analisi in corso… interrogo i server autoritativi (può richiedere fino a 30 secondi).',
    async () => renderReport(await api('/api/zone', { domain })));
});

if (loadQuery(form, 'domain')) form.requestSubmit();
