import { el, api, badge, table, syncQuery, loadQuery, runTool, section } from './common.js';

// Badge for one dnsbl.Result. On allow lists (DNSWL) being listed is good news.
export function resultBadge(r) {
  switch (r.status) {
    case 'listed': return r.allow ? badge('ok', 'presente') : badge(r.severity || 'fail', 'listato');
    case 'clean': return r.allow ? badge('info', 'assente') : badge('ok', 'pulito');
    case 'refused': return badge('warn', 'non affidabile');
    default: return badge('info', 'errore');
  }
}

// Table of dnsbl.Result, also used by the mail report and the header analysis.
export function renderResults(results) {
  return table(['Lista', 'Bersaglio', 'Esito', 'Dettagli'], results.map((r) => el('tr', { class: r.status === 'listed' && !r.allow ? 'diff' : null },
    el('td', {}, el('strong', {}, r.list), el('div', { class: 'muted' }, r.zone)),
    el('td', { class: 'mono', title: r.query }, r.target),
    el('td', {}, resultBadge(r)),
    el('td', {},
      r.codes?.map((c) => el('div', {}, el('code', {}, c.code), ' ', c.meaning)),
      r.txt?.map((t) => el('div', { class: 'muted' }, t)),
      r.error && el('div', { class: r.status === 'refused' ? 'error' : 'muted' }, r.error),
      r.delist && el('div', {}, el('a', { href: r.delist, target: '_blank', rel: 'noopener noreferrer' }, 'Richiesta di rimozione'))))));
}

function renderReport(data) {
  const rep = data.report;
  const block = rep.results.filter((r) => !r.allow);
  const listed = block.filter((r) => r.status === 'listed').length;
  const refused = block.filter((r) => r.status === 'refused').length;
  const errors = block.filter((r) => r.status === 'error').length;
  const st = listed ? 'fail' : refused ? 'warn' : 'ok';
  return [
    el('div', { class: 'card-head' },
      el('h2', {}, rep.query),
      badge(st, `listato in ${listed} su ${block.length}`),
      refused > 0 && badge('warn', `${refused} non affidabili`),
      errors > 0 && badge('info', `${errors} errori`),
      el('span', { class: 'meta' }, `resolver ${data.resolver}`)),
    refused > 0 && el('p', { class: 'error' },
      'Alcune blacklist hanno rifiutato la query: di solito succede quando si usa un resolver pubblico (Spamhaus, URIBL, SURBL e altre lo bloccano). Quei risultati non dicono nulla sulla presenza in lista.'),
    rep.ips?.length > 0 && el('section', { class: 'card' },
      el('div', { class: 'card-head' }, el('h2', {}, 'Indirizzi controllati')),
      table(['IP', 'Origine'], rep.ips.map((t) => el('tr', {}, el('td', { class: 'mono' }, t.ip), el('td', {}, t.source))))),
    section(rep.section, { blacklist: renderResults }),
  ];
}

const form = document.querySelector('#bl-form');
if (form) {
  const out = document.querySelector('#out');
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const q = form.q.value.trim();
    syncQuery({ q });
    runTool(form, out, 'Interrogazione delle blacklist in corso…', async () => renderReport(await api('/api/blacklist', { q })));
  });
  if (loadQuery(form, 'q')) form.requestSubmit();
}
