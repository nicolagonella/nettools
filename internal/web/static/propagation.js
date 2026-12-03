import { el, api, badge, syncQuery, loadQuery, table, runTool } from './common.js';

const form = document.querySelector('#prop-form');
const out = document.querySelector('#out');

// Key identifying an answer set: errors never agree with anything.
const keyOf = (r) => (r.error ? `error:${r.ip}` : `${r.rcode}|${r.answers.join('\n')}`);

function render(data) {
  const rs = data.results;
  const groups = new Map();
  for (const r of rs) {
    const k = keyOf(r);
    groups.set(k, (groups.get(k) || 0) + 1);
  }
  let majorityKey = null;
  let best = 0;
  for (const [k, n] of groups) {
    if (!k.startsWith('error:') && n > best) { majorityKey = k; best = n; }
  }
  const answered = rs.filter((r) => !r.error).length;
  const status = best === rs.length ? 'ok' : best >= answered && answered > 0 ? 'info' : 'warn';
  const majority = rs.find((r) => keyOf(r) === majorityKey);

  // Distinct answer sets get a number, so identical rows are easy to spot.
  const groupNo = new Map();
  for (const [k] of [...groups].sort((a, b) => b[1] - a[1])) {
    if (!k.startsWith('error:')) groupNo.set(k, groupNo.size + 1);
  }

  const answersCell = (r) => {
    if (r.error) return el('span', { class: 'muted' }, r.error);
    if (!r.answers.length) return el('span', { class: 'muted' }, r.rcode === 'NOERROR' ? 'nessun record' : r.rcode);
    return r.answers.map((a, i) => [i ? el('br') : null, a]);
  };

  return [
    el('div', { class: 'card' },
      el('div', { class: 'card-head' },
        el('h2', {}, `${data.name} ${data.type}`),
        badge(status, `${best}/${rs.length} concordi`),
        el('span', { class: 'meta' }, `${answered} resolver hanno risposto`)),
      majority && el('p', {}, 'Risposta più comune: ',
        majority.answers.length ? el('code', {}, majority.answers.join(' · ')) : el('span', { class: 'muted' }, majority.rcode === 'NOERROR' ? 'nessun record' : majority.rcode)),
      groups.size > 1 && el('p', { class: 'muted' }, 'Le righe evidenziate differiscono dalla risposta più comune: può trattarsi di propagazione in corso, di risposte geolocalizzate (CDN) o di un resolver che filtra.'),
      table(['Resolver', 'Paese', 'IP', 'Gruppo', 'Risposta', 'TTL', 'RTT'], rs.map((r) => el('tr', { class: keyOf(r) === majorityKey ? null : 'diff' },
        el('td', {}, r.name),
        el('td', {}, r.country),
        el('td', { class: 'mono' }, r.ip),
        el('td', {}, r.error ? badge('fail', 'errore') : badge(keyOf(r) === majorityKey ? 'ok' : 'warn', `#${groupNo.get(keyOf(r))}`)),
        el('td', { class: 'mono' }, answersCell(r)),
        el('td', {}, r.ttl ?? ''),
        el('td', {}, r.error ? '' : `${r.rtt_ms} ms`))))),
  ];
}

form.addEventListener('submit', (e) => {
  e.preventDefault();
  const name = form.elements.namedItem('name').value.trim();
  const type = form.elements.namedItem('type').value;
  syncQuery({ name, type });
  runTool(form, out, 'Interrogo i resolver…', async () => render(await api('/api/propagation', { name, type })));
});

if (loadQuery(form, 'name')) form.requestSubmit();
