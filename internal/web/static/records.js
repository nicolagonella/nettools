import { el, api, syncQuery, loadQuery, section, runTool } from './common.js';

const common = document.querySelector('#common');
const valueForm = document.querySelector('#value-form');
const zone = document.querySelector('#zone');
const out = document.querySelector('#out');
const copyMsg = document.querySelector('#copy-msg');
const policyLabel = document.querySelector('#policy-label');
const builders = Object.fromEntries([...document.querySelectorAll('form.builder')].map((f) => [f.dataset.type, f]));

// Where each record is published, relative to the domain.
const PREFIX = { spf: '', dmarc: '_dmarc.', 'mta-sts': '_mta-sts.', 'tls-rpt': '_smtp._tls.', bimi: 'default._bimi.' };

// Splits a list typed with spaces, commas or semicolons.
const list = (s) => s.split(/[\s,;]+/).filter(Boolean);

// Report addresses: plain e-mail addresses become mailto: URIs.
const uris = (s) => list(s).map((u) => (/^(mailto:|https:)/i.test(u) ? u : `mailto:${u}`)).join(',');

const BUILD = {
  spf: (f) => {
    const terms = ['v=spf1'];
    if (f.elements.mx.checked) terms.push('mx');
    if (f.elements.a.checked) terms.push('a');
    for (const ip of list(f.elements.ip4.value)) terms.push(`ip4:${ip}`);
    for (const ip of list(f.elements.ip6.value)) terms.push(`ip6:${ip}`);
    for (const inc of list(f.elements.include.value)) terms.push(`include:${inc}`);
    terms.push(f.elements.all.value);
    return terms.join(' ');
  },

  dmarc: (f) => {
    const tags = ['v=DMARC1', `p=${f.elements.p.value}`];
    if (f.elements.sp.value) tags.push(`sp=${f.elements.sp.value}`);
    const pct = f.elements.pct.value.trim();
    if (pct !== '' && pct !== '100') tags.push(`pct=${pct}`);
    if (f.elements.rua.value.trim()) tags.push(`rua=${uris(f.elements.rua.value)}`);
    if (f.elements.ruf.value.trim()) {
      tags.push(`ruf=${uris(f.elements.ruf.value)}`);
      if (f.elements.fo.value !== '0') tags.push(`fo=${f.elements.fo.value}`);
    }
    if (f.elements.adkim.value === 's') tags.push('adkim=s');
    if (f.elements.aspf.value === 's') tags.push('aspf=s');
    return tags.join('; ');
  },

  'mta-sts': (f) => `v=STSv1; id=${f.elements.id.value.trim()}`,

  'tls-rpt': (f) => `v=TLSRPTv1; rua=${uris(f.elements.rua.value)}`,

  bimi: (f) => `v=BIMI1; l=${f.elements.l.value.trim()}; a=${f.elements.a.value.trim()}`,
};

function buildPolicy(f) {
  const lines = ['version: STSv1', `mode: ${f.elements.mode.value}`];
  for (const mx of list(f.elements.mx.value)) lines.push(`mx: ${mx}`);
  lines.push(`max_age: ${f.elements.max_age.value.trim()}`);
  return lines.join('\n') + '\n';
}

// MTA-STS id: any change of the policy needs a new one; the timestamp works.
function newID() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
}

const currentType = () => common.elements.t.value;
const domain = () => common.elements.d.value.trim().replace(/\.$/, '').toLowerCase();

// TXT presentation format: strings of at most 255 characters, quoted.
function txtStrings(v) {
  const parts = [];
  for (let i = 0; i < v.length; i += 255) parts.push(v.slice(i, i + 255));
  if (!parts.length) parts.push('');
  return parts.map((p) => `"${p.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`).join(' ');
}

function renderZone() {
  const t = currentType();
  const name = `${PREFIX[t]}${domain() || 'example.com'}.`;
  const value = valueForm.elements.value.value.trim();
  zone.textContent = `${name} IN TXT ${txtStrings(value)}`;
  if (t === 'mta-sts') {
    document.querySelector('#policy-url').textContent = `https://mta-sts.${domain() || 'example.com'}/.well-known/mta-sts.txt`;
  }
}

function rebuild() {
  const t = currentType();
  const f = builders[t];
  valueForm.elements.value.value = BUILD[t](f);
  if (t === 'mta-sts') valueForm.elements.policy.value = buildPolicy(f);
  renderZone();
}

function selectType(t) {
  if (!BUILD[t]) t = 'spf';
  common.elements.t.value = t;
  for (const [k, f] of Object.entries(builders)) f.hidden = k !== t;
  for (const b of document.querySelectorAll('#tabs button')) b.classList.toggle('active', b.dataset.type === t);
  policyLabel.hidden = t !== 'mta-sts';
  out.replaceChildren();
  copyMsg.textContent = '';
  rebuild();
  sync();
}

const sync = () => syncQuery({ d: common.elements.d.value.trim(), t: currentType() });

// Renderers for the Details payload of the validated section.
const DETAILS = {
  spf: (root) => {
    const node = (n) => el('li', {},
      el('strong', {}, n.domain), n.via && el('span', { class: 'muted' }, ` (${n.via})`),
      n.record && el('div', {}, el('code', {}, n.record)),
      n.error && el('div', { class: 'node-err' }, n.error),
      n.children?.length && el('ul', {}, n.children.map(node)));
    return el('details', { class: 'more', open: true }, el('summary', {}, 'Albero include/redirect'), el('ul', { class: 'tree' }, node(root)));
  },
  'mta-sts': (p) => el('details', { class: 'more' }, el('summary', {}, 'Policy interpretata'),
    el('dl', { class: 'kv' },
      el('dt', {}, 'mode'), el('dd', {}, p.mode),
      el('dt', {}, 'mx'), el('dd', {}, (p.mx ?? []).join(', ') || '—'),
      el('dt', {}, 'max_age'), el('dd', {}, `${p.max_age} s (${(p.max_age / 86400).toFixed(1)} giorni)`))),
};

async function copyRecord() {
  const text = currentType() === 'mta-sts'
    ? `${zone.textContent}\n\n# ${document.querySelector('#policy-url').textContent}\n${valueForm.elements.policy.value}`
    : zone.textContent;
  try {
    await navigator.clipboard.writeText(text);
    copyMsg.textContent = 'Copiato negli appunti.';
  } catch {
    // The clipboard API needs HTTPS (it is not available on plain-HTTP LAN access).
    const range = document.createRange();
    range.selectNodeContents(zone);
    const sel = window.getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
    copyMsg.textContent = 'Copia automatica non disponibile: il testo è selezionato, premi Ctrl+C.';
  }
}

function validate() {
  const body = { type: currentType(), domain: domain(), value: valueForm.elements.value.value };
  if (body.type === 'mta-sts') body.policy = valueForm.elements.policy.value;
  const btn = document.querySelector('#validate');
  btn.disabled = true;
  runTool(valueForm, out, body.domain ? 'Validazione in corso (con query DNS reali)…' : 'Validazione in corso…', async () => {
    try {
      const sec = await api('/api/validate', {}, body);
      return section(sec, DETAILS);
    } finally {
      btn.disabled = false;
    }
  });
}

async function loadMX() {
  const d = domain();
  const f = builders['mta-sts'];
  if (!d) {
    copyMsg.textContent = 'Inserisci prima il dominio.';
    return;
  }
  try {
    const r = await api('/api/dns', { name: d, type: 'MX' });
    const hosts = (r.results?.[0]?.result?.answer ?? [])
      .filter((a) => a.type === 'MX')
      .map((a) => a.data.split(/\s+/)[1]?.replace(/\.$/, ''))
      .filter((h) => h && h !== '');
    if (!hosts.length) {
      copyMsg.textContent = `Nessun record MX per ${d}.`;
      return;
    }
    f.elements.mx.value = hosts.join(' ');
    copyMsg.textContent = '';
    rebuild();
  } catch (err) {
    copyMsg.textContent = err.message;
  }
}

for (const f of Object.values(builders)) {
  f.addEventListener('input', rebuild);
  f.addEventListener('change', rebuild);
  f.addEventListener('submit', (e) => e.preventDefault());
}
for (const b of document.querySelectorAll('#tabs button')) b.addEventListener('click', () => selectType(b.dataset.type));
common.addEventListener('submit', (e) => {
  e.preventDefault();
  validate();
});
common.elements.d.addEventListener('input', () => {
  renderZone();
  sync();
});
valueForm.addEventListener('submit', (e) => e.preventDefault());
valueForm.elements.value.addEventListener('input', renderZone);
document.querySelector('#copy').addEventListener('click', copyRecord);
document.querySelector('#validate').addEventListener('click', validate);
document.querySelector('#new-id').addEventListener('click', () => {
  builders['mta-sts'].elements.id.value = newID();
  rebuild();
});
document.querySelector('#load-mx').addEventListener('click', loadMX);

builders['mta-sts'].elements.id.value = newID();
loadQuery(common, 'd');
const d0 = domain();
if (d0) {
  builders.dmarc.elements.rua.placeholder = `dmarc@${d0}`;
  builders['tls-rpt'].elements.rua.placeholder = `tlsrpt@${d0}`;
}
selectType(common.elements.t.value);
