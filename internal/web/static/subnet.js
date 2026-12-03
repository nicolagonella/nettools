import { el, badge, table, syncQuery, loadQuery } from './common.js';
import * as M from './subnet-math.js';

const form = document.querySelector('#subnet-form');
const out = document.querySelector('#out');
const aggForm = document.querySelector('#agg-form');
const aggOut = document.querySelector('#agg-out');

const MAX_ROWS = 256;
const num = (n) => n.toLocaleString('it-IT');
const cidr = (v, net, p) => `${M.fmt(v, net)}/${p}`;

function kv(pairs) {
  return el('dl', { class: 'kv' }, pairs.filter(Boolean).filter(([, v]) => v != null && v !== '')
    .map(([k, v]) => [el('dt', {}, k), el('dd', {}, v)]));
}

// Size of a block, with the power of two for the large IPv6 ones.
function sizeText(n, exp) {
  return exp > 32 ? `2^${exp} (${num(n)})` : num(n);
}

// 32 bits in dotted groups of 8, the network part highlighted.
function binary(n, p) {
  const s = n.toString(2).padStart(32, '0').replace(/(.{8})(?!$)/g, '$1.');
  const cut = p === 0 ? 0 : p + Math.floor((p - 1) / 8);
  return el('span', { class: 'bits' }, el('span', { class: 'net' }, s.slice(0, cut)), s.slice(cut));
}

function renderInfo(i) {
  const cls = M.classify(i.v, i.n);
  const isNet = i.n === i.net;
  const rev = M.reverseZones(i);
  const hostBits = i.bits - i.p;
  const v4 = i.v === 4;

  let usableNote = '';
  if (v4 && i.p === 31) usableNote = ' (punto-punto, RFC 3021)';
  if (v4 && i.p === 32) usableNote = ' (singolo host)';
  if (!v4 && i.p === 127) usableNote = ' (punto-punto, RFC 6164)';

  const zones = [
    rev.zones.map((z) => el('div', {}, z)),
    rev.total > BigInt(rev.zones.length) && el('div', { class: 'muted' }, `… ${num(rev.total)} zone in totale`),
    rev.rfc2317 && el('div', { class: 'muted' }, `rete più piccola di una /24: delega classless RFC 2317, es. ${rev.rfc2317}`),
  ];

  return el('section', { class: 'card' },
    el('div', { class: 'card-head' },
      el('h2', {}, cidr(i.v, i.net, i.p)),
      badge('info', v4 ? 'IPv4' : 'IPv6'),
      badge(cls.status, cls.label),
      !isNet && el('span', { class: 'meta' }, `indirizzo ${M.fmt(i.v, i.n)} dentro la rete`)),
    kv([
      ['Indirizzo', M.fmt(i.v, i.n)],
      !v4 && ['Indirizzo espanso', M.expandV6(i.n)],
      ['Rete', M.fmt(i.v, i.net)],
      !v4 && ['Rete espansa', M.expandV6(i.net)],
      v4 && ['Broadcast', i.p <= 30 ? M.formatV4(i.last) : el('span', { class: 'muted' }, 'nessuno')],
      [v4 ? 'Primo host' : 'Primo indirizzo', M.fmt(i.v, i.first)],
      [v4 ? 'Ultimo host' : 'Ultimo indirizzo', M.fmt(i.v, i.lastUsable)],
      ['Indirizzi', sizeText(i.size, hostBits)],
      ['Host utilizzabili', [sizeText(i.usable, hostBits), usableNote]],
      ['Prefisso', `/${i.p}`],
      ['Maschera', M.fmt(i.v, i.mask)],
      v4 && ['Wildcard', M.formatV4(i.host)],
      v4 && ['Classe', M.v4Class(i.n)],
      v4 && ['Binario indirizzo', binary(i.n, i.p)],
      v4 && ['Binario maschera', binary(i.mask, i.p)],
      ['Zona inversa', zones],
      ['PTR dell\'indirizzo', M.ptrName(i.v, i.n)],
    ]),
    !v4 && el('p', { class: 'muted' }, 'In IPv6 non c\'è broadcast; il primo indirizzo è l\'anycast subnet-router. Una LAN usa normalmente una /64.'));
}

function renderContains(i, raw) {
  let a;
  try {
    a = M.compute(M.parseCIDR(raw));
  } catch (err) {
    return el('p', { class: 'error' }, err.message);
  }
  const label = a.p === a.bits ? M.fmt(a.v, a.n) : cidr(a.v, a.net, a.p);
  let ok = false;
  let why;
  if (a.v !== i.v) why = 'famiglia di indirizzi diversa';
  else if (a.p < i.p) why = 'il prefisso indicato è più grande della rete';
  else ok = M.contains(i, a.net);
  return el('section', { class: 'card' },
    el('div', { class: 'card-head' }, el('h2', {}, 'Contiene?'), badge(ok ? 'ok' : 'fail', ok ? 'sì' : 'no')),
    el('p', {}, el('code', {}, label), ok ? ' appartiene a ' : ' non appartiene a ', el('code', {}, cidr(i.v, i.net, i.p)),
      why && el('span', { class: 'muted' }, ` (${why})`)));
}

function renderSplit(i, np) {
  if (i.p === i.bits) return el('p', { class: 'error' }, `Una /${i.p} è un singolo indirizzo: non si può suddividere.`);
  if (!(np > i.p && np <= i.bits)) {
    return el('p', { class: 'error' }, `Per suddividere una /${i.p} serve un prefisso tra /${i.p + 1} e /${i.bits}.`);
  }
  const { total, list } = M.split(i, np);
  const v4 = i.v === 4;
  const head = v4 ? ['#', 'Rete', 'Primo host', 'Ultimo host', 'Broadcast'] : ['#', 'Rete', 'Ultimo indirizzo'];
  const rows = list.map((s, k) => el('tr', {},
    el('td', {}, k + 1), el('td', { class: 'mono' }, cidr(i.v, s.net, s.p)),
    v4 && el('td', { class: 'mono' }, M.formatV4(s.first)),
    el('td', { class: 'mono' }, M.fmt(i.v, s.lastUsable)),
    v4 && el('td', { class: 'mono' }, s.p <= 30 ? M.formatV4(s.last) : '—')));
  const hosts = list[0].usable;
  return el('section', { class: 'card' },
    el('div', { class: 'card-head' }, el('h2', {}, `Suddivisione in /${np}`),
      badge('info', `${num(total)} sottoreti`),
      el('span', { class: 'meta' }, `${sizeText(hosts, i.bits - np)} ${v4 ? 'host utilizzabili' : 'indirizzi'} ciascuna`)),
    total > BigInt(list.length) && el('p', { class: 'muted' }, `Mostrate le prime ${list.length} di ${num(total)}.`),
    table(head, rows));
}

function syncAll() {
  syncQuery({ q: form.elements.q.value.trim(), split: form.elements.split.value, contains: form.elements.contains.value.trim(), agg: aggForm.elements.agg.value.trim() });
}

function calc() {
  const q = form.elements.q.value.trim();
  if (!q) return;
  let info;
  try {
    info = M.compute(M.parseCIDR(q));
  } catch (err) {
    out.replaceChildren(el('p', { class: 'error' }, err.message));
    return;
  }
  const nodes = [renderInfo(info)];
  if (form.elements.contains.value.trim()) nodes.push(renderContains(info, form.elements.contains.value.trim()));
  if (form.elements.split.value !== '') nodes.push(renderSplit(info, Number(form.elements.split.value)));
  out.replaceChildren(...nodes);
}

function aggregate() {
  const tokens = aggForm.elements.agg.value.split(/[\s,;]+/).filter(Boolean);
  if (!tokens.length) {
    aggOut.replaceChildren();
    return;
  }
  const errors = [];
  const notes = [];
  const fam = { 4: [], 6: [] };
  for (const t of tokens) {
    try {
      const i = M.compute(M.parseCIDR(t));
      if (i.n !== i.net) notes.push(`${t} → ${cidr(i.v, i.net, i.p)}`);
      fam[i.v].push(i);
    } catch (err) {
      errors.push(err.message);
    }
  }
  const result = [4, 6].flatMap((v) => (fam[v].length ? M.aggregate(fam[v], M.BITS[v]).map((r) => cidr(v, r.net, r.p)) : []));
  const valid = fam[4].length + fam[6].length;
  aggOut.replaceChildren(el('section', { class: 'card' },
    el('div', { class: 'card-head' }, el('h2', {}, 'Prefissi aggregati'),
      badge(result.length < valid ? 'ok' : 'info', `${valid} → ${result.length}`)),
    result.length ? el('pre', {}, result.join('\n')) : el('p', { class: 'muted' }, 'Nessun prefisso valido.'),
    errors.length && el('ul', { class: 'findings' }, errors.map((e) => el('li', { class: 'fail' }, e))),
    notes.length && el('details', { class: 'more' }, el('summary', {}, `${notes.length} prefissi con bit di host impostati, normalizzati`),
      el('pre', {}, notes.join('\n')))));
}

form.addEventListener('submit', (e) => {
  e.preventDefault();
  syncAll();
  calc();
});

aggForm.addEventListener('submit', (e) => {
  e.preventDefault();
  syncAll();
  aggregate();
});

loadQuery(form, 'q');
loadQuery(aggForm, 'agg');
calc();
aggregate();
