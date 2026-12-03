import { el, api, badge, table, runTool } from './common.js';

const form = document.querySelector('#ip-form');
const out = document.querySelector('#out');

// navigator.clipboard needs a secure context: over plain http (LAN) fall
// back to selecting the text so the user can press Ctrl+C.
async function copy(node, btn) {
  const text = node.textContent;
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = 'Copiato';
  } catch {
    const range = document.createRange();
    range.selectNodeContents(node);
    const sel = getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
    btn.textContent = 'Selezionato: premi Ctrl+C';
  }
  setTimeout(() => { btn.textContent = 'Copia'; }, 2500);
}

function kv(pairs) {
  return el('dl', { class: 'kv' }, pairs.filter(([, v]) => v != null && v !== '' && v !== false)
    .map(([k, v]) => [el('dt', {}, k), el('dd', {}, v)]));
}

function render(r) {
  const ipNode = el('span', { class: 'ip' }, r.ip || '—');
  const btn = el('button', { type: 'button', class: 'secondary' }, 'Copia');
  btn.addEventListener('click', () => copy(ipNode, btn));

  let ptr = r.private ? el('span', { class: 'muted' }, 'non cercato (indirizzo privato)') : '—';
  if (r.ptr?.length) ptr = r.ptr.join(', ');
  else if (r.ptr_error) ptr = el('span', { class: 'muted' }, `errore: ${r.ptr_error}`);
  else if (!r.private) ptr = el('span', { class: 'muted' }, 'nessun PTR');

  return el('section', { class: 'card' },
    el('div', { class: 'bigip' }, ipNode, btn,
      badge('info', r.version),
      r.cloudflare ? badge('ok', 'via Cloudflare') : badge('info', 'connessione diretta'),
      r.private && badge('warn', 'privato')),
    kv([
      ['Origine', r.cloudflare ? 'dichiarato da Cloudflare (Cf-Connecting-IP)' : 'indirizzo TCP della connessione'],
      ['PTR', ptr],
      ['Paese', r.country],
      ['Cf-Ray', r.ray],
      ['Utente Access', r.user],
      ['X-Forwarded-For', r.forwarded_for],
      ['Indirizzo remoto', r.remote_addr],
      ['Protocollo', r.proto],
      ['User agent', r.user_agent],
      ['Lingue', r.accept_language],
    ]),
    el('details', { class: 'more' },
      el('summary', {}, `Header della richiesta (${r.headers.length})`),
      table(['Nome', 'Valore'], r.headers.map((h) => el('tr', {}, el('td', {}, h.name), el('td', { class: 'mono' }, h.value)))),
      el('p', { class: 'muted' }, 'Cookie, Authorization e il JWT di Cloudflare Access non sono mostrati.')));
}

form.addEventListener('submit', (e) => {
  e.preventDefault();
  runTool(form, out, 'Ricerca in corso…', async () => render(await api('/api/myip')));
});

form.requestSubmit();
