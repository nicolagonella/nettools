import { el, api, badge, syncQuery, loadQuery, table, fmtDate, section, summary } from './common.js';
import { renderResults as blacklistResults } from './blacklist.js';

const form = document.querySelector('#mail-form');
const out = document.querySelector('#out');

// Per-section renderers for the `details` payload.
const DETAILS = {
  mx: (hosts) => table(['Pref', 'Host', 'IP', 'PTR', 'FCrDNS'],
    hosts.flatMap((h) => (h.addrs?.length ? h.addrs : [{}]).map((a, i) => el('tr', {},
      el('td', {}, i ? '' : h.pref), el('td', { class: 'mono' }, i ? '' : h.host),
      el('td', { class: 'mono' }, a.ip ?? '—'), el('td', { class: 'mono' }, a.ptr ?? '—'),
      el('td', {}, a.ip ? badge(a.fcrdns ? 'ok' : 'warn', a.fcrdns ? 'sì' : 'no') : ''))))),

  spf: (root) => {
    const node = (n) => el('li', {},
      el('strong', {}, n.domain), n.via && el('span', { class: 'muted' }, ` (${n.via})`),
      n.record && el('div', {}, el('code', {}, n.record)),
      n.error && el('div', { class: 'node-err' }, n.error),
      n.children?.length && el('ul', {}, n.children.map(node)));
    return el('details', { class: 'more' }, el('summary', {}, 'Albero include/redirect'), el('ul', { class: 'tree' }, node(root)));
  },

  dkim: (keys) => table(['Selettore', 'Tipo', 'Bit', 'Note'], keys.map((k) => el('tr', {},
    el('td', { class: 'mono' }, k.selector), el('td', {}, k.key_type), el('td', {}, k.bits || '—'),
    el('td', {}, [k.revoked && 'revocata', k.testing && 't=y', k.error].filter(Boolean).join(', '))))),

  blacklist: (results) => el('details', { class: 'more', open: results.some((r) => r.status === 'listed' && !r.allow) },
    el('summary', {}, 'Esito per lista'), blacklistResults(results)),

  'mta-sts': (p) => el('details', { class: 'more' }, el('summary', {}, 'Policy scaricata'), el('pre', {}, p.raw)),

  smtp: (probes) => table(['Host', 'IP', 'Banner', 'TLS', 'Certificato', 'Scadenza', 'Tempo'], probes.map((p) => el('tr', {},
    el('td', { class: 'mono' }, p.host), el('td', { class: 'mono' }, p.ip),
    el('td', { class: 'mono' }, p.banner ?? ''),
    el('td', {}, p.error ? badge('fail', 'errore') : p.starttls ? [p.tls_version, el('br'), el('small', { class: 'muted' }, p.cipher)] : badge('fail', 'no STARTTLS')),
    el('td', {}, p.cert_subject ?? '', p.cert_issuer && el('div', { class: 'muted' }, p.cert_issuer), p.cert_error && el('div', { class: 'node-err' }, p.cert_error)),
    el('td', {}, p.cert_not_after ? fmtDate(p.cert_not_after) : ''),
    el('td', {}, `${(p.elapsed_ms / 1000).toFixed(1)} s`)))),
};

function renderReport(r) {
  return [
    el('div', { class: 'card-head' },
      el('h2', {}, r.domain),
      badge(r.dnssec ? 'ok' : 'info', r.dnssec ? 'DNSSEC validato' : 'DNSSEC non attivo'),
      el('span', { class: 'meta' }, `${(r.duration_ms / 1000).toFixed(1)} s`)),
    summary(r.sections),
    r.sections.map((s) => section(s, DETAILS)),
  ].flat();
}

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  const domain = form.domain.value.trim();
  const selectors = form.selectors.value.trim();
  const smtp = form.smtp.checked;
  syncQuery({ domain, selectors, smtp: smtp ? '' : '0' });

  const btn = form.querySelector('button');
  btn.disabled = true;
  out.replaceChildren(el('p', { class: 'loading' }, smtp ? 'Analisi in corso… il test SMTP può richiedere fino a 30 secondi.' : 'Analisi in corso…'));
  try {
    const r = await api('/api/mail', { domain, selectors, smtp: smtp ? '' : '0' });
    out.replaceChildren(...renderReport(r));
  } catch (err) {
    out.replaceChildren(el('p', { class: 'error gameover' }, err.message));
  } finally {
    btn.disabled = false;
  }
});

if (loadQuery(form, 'domain')) form.requestSubmit();
