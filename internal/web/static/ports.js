import { el, api, badge, syncQuery, loadQuery, table, section, runTool } from './common.js';

const form = document.querySelector('#ports-form');
const out = document.querySelector('#out');

const STATE = {
  open: ['ok', 'aperta'],
  closed: ['info', 'chiusa'],
  filtered: ['info', 'filtrata'],
  blocked: ['fail', 'non consentita'],
  error: ['warn', 'errore'],
};

const DETAILS = {
  ports: (rows) => table(['Porta', 'Servizio', 'Stato', 'Banner', 'Tempo'], rows.map((r) => {
    const [st, label] = STATE[r.state] ?? ['info', r.state];
    return el('tr', { class: r.state === 'open' ? null : 'dim' },
      el('td', {}, r.port),
      el('td', {}, r.service ?? ''),
      el('td', {}, r.state === 'open' && r.risky ? badge('warn', 'aperta') : badge(st, label)),
      el('td', { class: 'mono' }, r.banner ?? '', r.error && el('div', {}, el('small', {}, r.error))),
      el('td', { class: 'nowrap' }, `${r.ms} ms`));
  })),
};

function render(r) {
  return [
    el('div', { class: 'card-head' },
      el('h2', {}, r.host === r.ip ? r.ip : `${r.host} (${r.ip})`),
      el('span', { class: 'meta' }, `${r.results.length} porte · ${(r.duration_ms / 1000).toFixed(1)} s`)),
    r.note && el('p', { class: 'muted' }, r.note),
    r.sections.map((s) => section(s, DETAILS)),
    el('p', { class: 'note' }, 'Chiusa: il server rifiuta la connessione. Filtrata: nessuna risposta entro 3 secondi (firewall). Il banner è ciò che il servizio invia appena connessi, letto per al massimo 1,5 secondi.'),
  ];
}

form.addEventListener('submit', (e) => {
  e.preventDefault();
  const params = { host: form.host.value.trim(), ports: form.ports.value.trim() };
  syncQuery(params);
  runTool(form, out, 'Scansione in corso…', async () => render(await api('/api/ports', params)));
});

if (loadQuery(form, 'host')) form.requestSubmit();
