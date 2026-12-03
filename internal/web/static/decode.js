import { el, api, badge, syncQuery, loadQuery, fmtDateTime, runTool } from './common.js';

// The textarea content can be sensitive (keys, tokens): only the selected
// mode goes into the URL, never the data.
const form = document.querySelector('#decode-form');
const input = document.querySelector('#input');
const out = document.querySelector('#out');
const dirLabel = document.querySelector('#dir-label');

const MODE_LABEL = {
  pem: 'Certificato / chiave', jwt: 'JWT', base64: 'Base64', url: 'URL encoding',
  hex: 'Esadecimale', ts: 'Timestamp', hash: 'Hash',
};
const HAS_DIR = new Set(['base64', 'url', 'hex']);

// ---- generic helpers ----

const utf8 = new TextEncoder();
const strictUtf8 = new TextDecoder('utf-8', { fatal: true });

function kv(pairs) {
  return el('dl', { class: 'kv' }, pairs.filter(([, v]) => v != null && v !== '' && !(Array.isArray(v) && !v.length))
    .map(([k, v]) => [el('dt', {}, k), el('dd', {}, Array.isArray(v) ? v.map((x) => el('div', {}, x)) : v)]));
}

function card(title, badges, ...body) {
  return el('section', { class: 'card' }, el('div', { class: 'card-head' }, el('h2', {}, title), badges), body);
}

const toHex = (bytes, sep = '') => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join(sep);

// Returns the UTF-8 text of bytes, or null if they are not valid UTF-8.
function bytesToText(bytes) {
  try {
    return strictUtf8.decode(bytes);
  } catch {
    return null;
  }
}

function bytesOutput(bytes) {
  const text = bytesToText(bytes);
  return [
    text != null ? el('pre', {}, text) : el('p', { class: 'muted' }, 'Il risultato non è testo UTF-8 valido: mostrato in esadecimale.'),
    text == null && el('pre', {}, toHex(bytes, ' ')),
    el('p', { class: 'muted' }, `${bytes.length} byte`),
  ];
}

// Accepts both the standard and the URL-safe alphabet, with or without padding.
function base64ToBytes(s) {
  let b = s.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
  if (!/^[A-Za-z0-9+/]*$/.test(b) || b.length % 4 === 1) throw new Error('Base64 non valido');
  b += '='.repeat((4 - (b.length % 4)) % 4);
  const bin = atob(b);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function bytesToBase64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}

const toBase64url = (b64) => b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

function relative(ms) {
  const d = ms - Date.now();
  const abs = Math.abs(d);
  let txt;
  if (abs < 60e3) txt = `${Math.round(abs / 1e3)} secondi`;
  else if (abs < 3600e3) txt = `${Math.round(abs / 60e3)} minuti`;
  else if (abs < 86400e3) txt = `${Math.round(abs / 3600e3)} ore`;
  else txt = `${Math.round(abs / 86400e3)} giorni`;
  return d >= 0 ? `tra ${txt}` : `${txt} fa`;
}

// ---- auto-detection ----

const JWT_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/;

function detect(s) {
  if (s.includes('-----BEGIN')) return 'pem';
  if (JWT_RE.test(s)) {
    try {
      JSON.parse(bytesToText(base64ToBytes(s.split('.')[0])));
      return 'jwt';
    } catch { /* not a JWT */ }
  }
  // DER of certificates and keys starts with SEQUENCE + long length: "MI".
  if (/^MI[A-Za-z0-9+/=\s]{40,}$/.test(s)) return 'pem';
  if (/^-?\d{9,13}(\.\d+)?$/.test(s)) return 'ts';
  if (/^\d{4}-\d{2}-\d{2}([T ][\d:.]+(Z|[+-]\d{2}:?\d{2})?)?$/.test(s)) return 'ts';
  if (/%[0-9A-Fa-f]{2}/.test(s)) return 'url';
  const hex = s.replace(/^0x/i, '').replace(/[\s:]/g, '');
  if (hex.length >= 2 && hex.length % 2 === 0 && /^[0-9A-Fa-f]+$/.test(hex) && /[A-Fa-f]|[\s:]/.test(s)) return 'hex';
  if (/^[A-Za-z0-9+/_\-\s]+={0,2}$/.test(s) && s.replace(/\s/g, '').length >= 4) {
    try {
      if (bytesToText(base64ToBytes(s)) != null) return 'base64';
    } catch { /* not base64 */ }
  }
  return null;
}

// ---- client-side decoders ----

function doJWT(s) {
  const parts = s.trim().split('.');
  if (parts.length !== 3) throw new Error('Un JWT ha tre parti separate da punti.');
  const part = (p, name) => {
    try {
      return JSON.parse(bytesToText(base64ToBytes(p)));
    } catch {
      throw new Error(`${name} del JWT non è JSON base64url valido.`);
    }
  };
  const header = part(parts[0], 'L\'header');
  const payload = part(parts[1], 'Il payload');
  const now = Date.now();
  const claim = (name, label) => {
    const v = payload[name];
    if (typeof v !== 'number') return null;
    const ms = v * 1000;
    let b = null;
    if (name === 'exp') b = ms < now ? badge('fail', 'scaduto') : badge('ok', 'valido');
    if (name === 'nbf' && ms > now) b = badge('warn', 'non ancora valido');
    return [label, el('span', {}, `${fmtDateTime(ms)} (${relative(ms)}) `, b)];
  };
  const expired = typeof payload.exp === 'number' && payload.exp * 1000 < now;
  return card('JWT', [
    badge('info', header.alg ?? 'alg?'),
    expired && badge('fail', 'scaduto'),
    header.alg === 'none' && badge('warn', 'senza firma'),
  ],
  kv([
    claim('exp', 'Scadenza (exp)'), claim('iat', 'Emesso (iat)'), claim('nbf', 'Valido da (nbf)'),
    ['Issuer (iss)', payload.iss], ['Subject (sub)', payload.sub],
    ['Audience (aud)', Array.isArray(payload.aud) ? payload.aud.join(', ') : payload.aud],
  ].filter(Boolean)),
  el('h3', {}, 'Header'), el('pre', {}, JSON.stringify(header, null, 2)),
  el('h3', {}, 'Payload'), el('pre', {}, JSON.stringify(payload, null, 2)),
  el('p', { class: 'muted' }, `La firma (${parts[2].length} caratteri) non viene verificata.`));
}

function doBase64(s, dir) {
  if (dir === 'enc') {
    const b64 = bytesToBase64(utf8.encode(s));
    return card('Base64', badge('info', 'codifica'),
      el('h3', {}, 'Standard'), el('pre', {}, b64),
      el('h3', {}, 'URL-safe (base64url, senza padding)'), el('pre', {}, toBase64url(b64)));
  }
  return card('Base64', badge('info', 'decodifica'), bytesOutput(base64ToBytes(s)));
}

function doURL(s, dir) {
  if (dir === 'enc') {
    return card('URL encoding', badge('info', 'codifica'),
      el('h3', {}, 'encodeURIComponent (parametro)'), el('pre', {}, encodeURIComponent(s)),
      el('h3', {}, 'encodeURI (URL intero)'), el('pre', {}, encodeURI(s)));
  }
  let dec;
  try {
    dec = decodeURIComponent(s.replace(/\+/g, ' '));
  } catch {
    throw new Error('Sequenza percent-encoding non valida (es. % non seguito da due cifre esadecimali o UTF-8 errato).');
  }
  let params = null;
  try {
    const u = new URL(s.trim());
    if ([...u.searchParams].length) params = [...u.searchParams];
  } catch { /* not a full URL */ }
  return card('URL encoding', badge('info', 'decodifica'), el('pre', {}, dec),
    params && [el('h3', {}, 'Parametri della query'), kv(params)]);
}

function doHex(s, dir) {
  if (dir === 'enc') {
    const bytes = utf8.encode(s);
    return card('Esadecimale', badge('info', 'codifica'),
      el('pre', {}, toHex(bytes)), el('pre', {}, toHex(bytes, ' ')), el('pre', {}, toHex(bytes, ':').toUpperCase()),
      el('p', { class: 'muted' }, `${bytes.length} byte (UTF-8)`));
  }
  const h = s.trim().replace(/0x/gi, '').replace(/[\s:,-]/g, '');
  if (!/^[0-9A-Fa-f]*$/.test(h) || h.length % 2) throw new Error('Esadecimale non valido: servono coppie di cifre 0-9 a-f.');
  const bytes = Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
  return card('Esadecimale', badge('info', 'decodifica'), bytesOutput(bytes));
}

function doTimestamp(s) {
  const t = s.trim();
  let ms;
  let unit = null;
  if (t === '') {
    ms = Date.now();
  } else if (/^-?\d+(\.\d+)?$/.test(t)) {
    const n = Number(t);
    // Above ~1e11 a value in seconds would be beyond year 5000: milliseconds.
    unit = Math.abs(n) >= 1e11 ? 'ms' : 's';
    ms = unit === 'ms' ? n : n * 1000;
  } else {
    ms = Date.parse(t);
    if (Number.isNaN(ms)) throw new Error('Né un numero né una data riconosciuta (es. 2025-01-31T10:00:00Z).');
  }
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) throw new Error('Valore fuori intervallo.');
  return card('Timestamp', badge('info', unit === 'ms' ? 'millisecondi' : unit === 's' ? 'secondi' : t === '' ? 'adesso' : 'data'),
    kv([
      ['Ora locale', d.toLocaleString('it-IT', { dateStyle: 'full', timeStyle: 'long' })],
      ['UTC', d.toLocaleString('it-IT', { dateStyle: 'full', timeStyle: 'long', timeZone: 'UTC' })],
      ['ISO 8601', d.toISOString()],
      ['RFC 2822', d.toUTCString()],
      ['Relativo', relative(ms)],
      ['Unix (secondi)', String(Math.floor(ms / 1000))],
      ['Unix (millisecondi)', String(Math.round(ms))],
    ]));
}

async function doHash(s) {
  if (!window.isSecureContext || !crypto.subtle) {
    throw new Error('Il calcolo degli hash usa crypto.subtle, disponibile solo in un contesto sicuro (HTTPS o localhost): apri la pagina tramite il tunnel HTTPS.');
  }
  const data = utf8.encode(s);
  const rows = [];
  for (const alg of ['SHA-1', 'SHA-256', 'SHA-512']) {
    const h = new Uint8Array(await crypto.subtle.digest(alg, data));
    rows.push([alg, toHex(h)], [`${alg} (base64)`, bytesToBase64(h)]);
  }
  return card('Hash', badge('info', `${data.length} byte UTF-8`), kv(rows),
    el('p', { class: 'muted' }, 'Calcolato sul testo esatto incollato, compresi spazi e a capo finali.'));
}

// ---- server-side: certificates and keys ----

const KIND_LABEL = { certificate: 'Certificato', csr: 'Richiesta di certificato (CSR)', crl: 'CRL', public_key: 'Chiave pubblica', private_key: 'Chiave privata', unknown: 'Blocco sconosciuto' };

const keyText = (k) => [k.type, k.bits && `${k.bits} bit`, k.curve].filter(Boolean).join(' · ');

function sansRows(s) {
  return [['SAN DNS', s.dns], ['SAN IP', s.ip], ['SAN email', s.email], ['SAN URI', s.uri]];
}

function cnOf(dn) {
  const m = /(?:^|,)CN=([^,]+)/.exec(dn);
  return m ? m[1] : dn;
}

function renderCert(c, idx, total) {
  const validity = c.expired ? badge('fail', `scaduto da ${-c.days_left} giorni`)
    : c.not_yet_valid ? badge('warn', 'non ancora valido')
      : badge(c.days_left < 15 ? 'fail' : c.days_left < 30 ? 'warn' : 'ok', `${c.days_left} giorni rimanenti`);
  return card(`${total > 1 ? `${idx + 1}. ` : ''}${cnOf(c.subject) || 'Certificato'}`, [
    validity,
    c.is_ca && badge('info', 'CA'),
    c.self_signed && badge('info', 'autofirmato'),
    c.signed_by_next === true && badge('ok', 'firmato dal successivo'),
    c.signed_by_next === false && badge('fail', 'catena interrotta'),
  ],
  c.chain_error && el('ul', { class: 'findings' }, el('li', { class: 'fail' }, c.chain_error)),
  kv([
    ['Subject', c.subject],
    ['Issuer', c.issuer],
    ['Seriale', c.serial],
    ['Valido dal', fmtDateTime(c.not_before)],
    ['Valido fino al', fmtDateTime(c.not_after)],
    ...sansRows(c.sans),
    ['Chiave', keyText(c.key)],
    ['Firma', c.signature_algorithm],
    ['Key usage', c.key_usage?.join(', ')],
    ['Extended key usage', c.ext_key_usage?.join(', ')],
    ['Basic constraints', c.basic_constraints ? `CA: ${c.is_ca ? 'sì' : 'no'}${c.max_path_len != null ? `, pathlen: ${c.max_path_len}` : ''}` : 'assenti'],
    ['Policy', c.policies],
    ['OCSP', c.ocsp],
    ['CA issuer (AIA)', c.issuing_cert_url],
    ['CRL', c.crl],
  ]),
  el('details', { class: 'more' }, el('summary', {}, 'Impronte e identificativi'),
    kv([
      ['SHA-256', c.sha256],
      ['SHA-1', c.sha1],
      ['SPKI SHA-256 (base64)', c.key.spki_sha256],
      ['Subject Key ID', c.ski],
      ['Authority Key ID', c.aki],
      ['Versione', `v${c.version}`],
    ])));
}

function renderBlock(b, idx, total) {
  if (b.error) return card(KIND_LABEL[b.kind] ?? b.kind, b.pem_type && badge('info', b.pem_type), el('p', { class: 'error' }, b.error));
  switch (b.kind) {
    case 'certificate':
      return renderCert(b.cert, idx, total);
    case 'csr': {
      const c = b.csr;
      return card(KIND_LABEL.csr, badge(c.signature_valid ? 'ok' : 'fail', c.signature_valid ? 'firma valida' : 'firma non valida'),
        kv([['Subject', c.subject], ...sansRows(c.sans), ['Chiave', keyText(c.key)], ['Firma', c.signature_algorithm],
          ['Errore firma', c.signature_error], ['SPKI SHA-256 (base64)', c.key.spki_sha256]]));
    }
    case 'crl': {
      const c = b.crl;
      const stale = c.next_update && new Date(c.next_update) < new Date();
      return card(KIND_LABEL.crl, stale ? badge('fail', 'scaduta') : badge('info', `${c.revoked} revocati`),
        kv([['Issuer', c.issuer], ['Numero', c.number], ['Emessa', fmtDateTime(c.this_update)],
          ['Prossimo aggiornamento', c.next_update && fmtDateTime(c.next_update)], ['Certificati revocati', String(c.revoked)],
          ['Firma', c.signature_algorithm]]));
    }
    case 'public_key':
      return card(KIND_LABEL.public_key, badge('info', b.key.type),
        kv([['Tipo', keyText(b.key)], ['SPKI SHA-256 (base64)', b.key.spki_sha256]]));
    case 'private_key':
      return card(KIND_LABEL.private_key, [badge('warn', 'segreta'), b.key.encrypted && badge('info', 'cifrata')],
        kv([['Tipo', keyText(b.key)], ['Formato', b.pem_type]]),
        el('p', { class: 'muted' }, 'Viene mostrato solo tipo e dimensione: la chiave non viene salvata né registrata.'));
    default:
      return card(KIND_LABEL.unknown, null, el('p', { class: 'muted' }, b.pem_type));
  }
}

async function doPEM(s) {
  const r = await api('/api/decode', {}, { pem: s });
  const certs = r.blocks.filter((b) => b.kind === 'certificate' && b.cert);
  const nodes = r.blocks.map((b, i) => renderBlock(b, certs.indexOf(b) >= 0 ? certs.indexOf(b) : i, certs.length));
  if (certs.length > 1) {
    const broken = certs.some((b) => b.cert.signed_by_next === false);
    nodes.unshift(el('p', {}, badge(broken ? 'fail' : 'ok', broken ? 'Catena non coerente' : 'Catena coerente'),
      ` ${certs.length} certificati; ognuno dovrebbe essere firmato dal successivo (foglia per prima).`));
  }
  return nodes;
}

// ---- wiring ----

async function run(mode, dir, s) {
  switch (mode) {
    case 'pem': return doPEM(s);
    case 'jwt': return doJWT(s);
    case 'base64': return doBase64(s, dir);
    case 'url': return doURL(s, dir);
    case 'hex': return doHex(s, dir);
    case 'ts': return doTimestamp(s);
    case 'hash': return doHash(s);
  }
  throw new Error(`Modalità sconosciuta: ${mode}`);
}

function updateDir() {
  dirLabel.hidden = !HAS_DIR.has(form.elements.mode.value);
  form.querySelector('button[type=submit]').textContent = form.elements.mode.value === 'hash' ? 'Calcola'
    : HAS_DIR.has(form.elements.mode.value) && form.elements.op.value === 'enc' ? 'Codifica' : 'Decodifica';
}

form.elements.mode.addEventListener('change', updateDir);
form.elements.op.addEventListener('change', updateDir);

form.addEventListener('submit', (e) => {
  e.preventDefault();
  const mode = form.elements.mode.value;
  const dir = form.elements.op.value;
  syncQuery({ mode: mode === 'auto' ? '' : mode, op: HAS_DIR.has(mode) && dir === 'enc' ? 'enc' : '' });
  const raw = input.value;
  runTool(form, out, 'Decodifica in corso…', async () => {
    let m = mode;
    let note = null;
    if (m === 'auto') {
      if (!raw.trim()) throw new Error('Incolla qualcosa da decodificare.');
      m = detect(raw.trim());
      if (!m) throw new Error('Formato non riconosciuto: scegli il tipo dall\'elenco.');
      note = el('p', { class: 'muted' }, 'Rilevato: ', badge('info', MODE_LABEL[m]), ' — se è sbagliato scegli il tipo dall\'elenco.');
    } else if (!raw.trim() && m !== 'ts' && m !== 'hash') {
      throw new Error('Incolla qualcosa da decodificare.');
    }
    // Hash and encoders work on the exact text; decoders on the trimmed one.
    const exact = m === 'hash' || (HAS_DIR.has(m) && mode !== 'auto' && dir === 'enc');
    return [note, await run(m, mode === 'auto' ? 'dec' : dir, exact ? raw : raw.trim())];
  });
});

loadQuery(form, 'mode');
if (!form.elements.mode.value) form.elements.mode.value = 'auto';
updateDir();
