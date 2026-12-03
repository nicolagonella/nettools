import { el, api, badge, syncQuery, loadQuery, table, fmtDate, runTool } from './common.js';

const form = document.querySelector('#whois-form');
const out = document.querySelector('#out');

const EVENT_LABEL = {
  registration: 'Registrazione', expiration: 'Scadenza', 'last changed': 'Ultima modifica',
  'last update of RDAP database': 'Aggiornamento database RDAP', transfer: 'Trasferimento',
  reregistration: 'Nuova registrazione', deletion: 'Cancellazione', reinstantiation: 'Ripristino',
};

const ROLE_LABEL = {
  registrant: 'Assegnatario', administrative: 'Amministrativo', technical: 'Tecnico', abuse: 'Abuso',
  billing: 'Fatturazione', registrar: 'Registrar', reseller: 'Rivenditore', sponsor: 'Sponsor',
  noc: 'NOC', notifications: 'Notifiche',
};

const fmtWhen = (s) => (s && !Number.isNaN(Date.parse(s)) ? fmtDate(s) : s || '');

// dl.kv from [label, value] pairs, skipping empty values.
function kv(pairs) {
  const rows = pairs.filter(([, v]) => v != null && v !== false && v !== '' && !(Array.isArray(v) && v.length === 0));
  return el('dl', { class: 'kv' }, rows.map(([k, v]) => [el('dt', {}, k), el('dd', {}, v)]));
}

const lines = (list) => list.map((x, i) => [i ? el('br') : null, x]);

function contactBlock(c) {
  return kv([
    ['Nome', c.name],
    ['Organizzazione', c.org],
    ['Handle', c.handle],
    ['IANA ID', c.iana_id],
    ['E-mail', c.emails && lines(c.emails.map((e) => el('a', { href: `mailto:${e}` }, e)))],
    ['Telefono', c.phones && lines(c.phones)],
    ['Indirizzo', c.address],
  ]);
}

function expiryBadge(r) {
  if (r.expires_in_days == null) return null;
  const d = r.expires_in_days;
  if (d < 0) return badge('fail', 'scaduto');
  if (d <= 30) return badge('warn', `scade tra ${d} giorni`);
  return badge('ok', `scade tra ${d} giorni`);
}

function mainBlock(r) {
  if (r.kind === 'domain') {
    return kv([
      ['Dominio', r.name],
      ['Nome Unicode', r.unicode_name],
      ['Handle', r.handle],
      ['Registrar', r.registrar && [r.registrar.name || r.registrar.org || r.registrar.handle, r.registrar.iana_id ? ` (IANA ${r.registrar.iana_id})` : '']],
      ['Registrazione', fmtWhen(r.registered)],
      ['Scadenza', r.expires && [fmtWhen(r.expires), ' ', expiryBadge(r)]],
      ['Ultima modifica', fmtWhen(r.last_changed)],
      ['Stato', r.status && lines(r.status)],
      ['Name server', r.nameservers && lines(r.nameservers)],
      ['DNSSEC', r.dnssec == null ? null : badge(r.dnssec ? 'ok' : 'info', r.dnssec ? 'delega firmata' : 'non firmato')],
    ]);
  }
  if (r.kind === 'ip') {
    return kv([
      ['Nome', r.name],
      ['Handle', r.handle],
      ['CIDR', r.cidrs && lines(r.cidrs)],
      ['Intervallo', r.start && `${r.start} – ${r.end}`],
      ['Tipo', r.type],
      ['Paese', r.country],
      ['Rete padre', r.parent],
      ['Stato', r.status && lines(r.status)],
    ]);
  }
  return kv([
    ['Nome', r.name],
    ['Handle', r.handle],
    ['AS', r.start_as != null && (r.start_as === r.end_as ? `AS${r.start_as}` : `AS${r.start_as} – AS${r.end_as}`)],
    ['Tipo', r.type],
    ['Paese', r.country],
    ['Stato', r.status && lines(r.status)],
  ]);
}

function render(r) {
  const cards = [
    el('section', { class: 'card' },
      el('div', { class: 'card-head' },
        el('h2', {}, r.query),
        r.kind === 'domain' && expiryBadge(r),
        el('span', { class: 'meta' }, r.source)),
      mainBlock(r)),
  ];
  if (r.abuse) {
    cards.push(el('section', { class: 'card' }, el('div', { class: 'card-head' }, el('h2', {}, 'Contatto abuse')), contactBlock(r.abuse)));
  }
  if (r.registrar && (r.registrar.emails || r.registrar.phones || r.registrar.address)) {
    cards.push(el('section', { class: 'card' }, el('div', { class: 'card-head' }, el('h2', {}, 'Registrar')), contactBlock(r.registrar)));
  }
  const others = (r.contacts || []).filter((c) => !(c.roles || []).includes('abuse') && (c.name || c.org || c.handle));
  if (others.length) {
    cards.push(el('section', { class: 'card' },
      el('div', { class: 'card-head' }, el('h2', {}, 'Contatti')),
      others.map((c) => el('details', { class: 'more', open: true },
        el('summary', {}, (c.roles || []).map((x) => ROLE_LABEL[x] || x).join(', ') || 'Contatto'),
        contactBlock(c)))));
  }
  const extra = [];
  if (r.events?.length) {
    extra.push(table(['Evento', 'Data'], r.events.map((e) => el('tr', {},
      el('td', {}, EVENT_LABEL[e.action] || e.action), el('td', { class: 'mono' }, e.date)))));
  }
  if (r.remarks?.length) extra.push(el('h3', {}, 'Note'), r.remarks.map((x) => el('pre', {}, x)));
  if (r.related?.length) {
    extra.push(el('p', {}, 'Dati del registrar: ', lines(r.related.map((u) => el('a', { href: u, rel: 'noreferrer', target: '_blank' }, u)))));
  }
  extra.push(el('details', { class: 'more' }, el('summary', {}, r.source?.startsWith('whois://') ? 'Risposta whois completa' : 'Risposta RDAP completa (JSON)'), el('pre', {}, r.raw || '')));
  cards.push(el('section', { class: 'card' }, el('div', { class: 'card-head' }, el('h2', {}, 'Dettagli')), extra));
  return cards;
}

form.addEventListener('submit', (e) => {
  e.preventDefault();
  const q = form.elements.namedItem('q').value.trim();
  syncQuery({ q });
  runTool(form, out, 'Interrogo il registro…', async () => render(await api('/api/whois', { q })));
});

if (loadQuery(form, 'q')) form.requestSubmit();
