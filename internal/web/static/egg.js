// Easter egg: Konami code (↑↑↓↓←→←→BA), or 7 clicks on "insert coin" in the
// footer, opens an arcade "HIGH SCORES" screen with the usual culprits.
// Loaded by every page with its own <script> tag (versioned: egg.js?v=N), not
// from common.js: Cloudflare keeps .js files cached, the HTML is not cached.
import { el } from './common.js';

document.head.append(el('link', { rel: 'stylesheet', href: 'egg.css?v=3' }));

const KONAMI = ['ArrowUp', 'ArrowUp', 'ArrowDown', 'ArrowDown', 'ArrowLeft', 'ArrowRight', 'ArrowLeft', 'ArrowRight', 'b', 'a'];

// Pixel-art pterodactyl facing right, two frames (wings up / down), 30x18.
// B body, W wing, E eye.
const PTERO = [[
  '...WW.........................',
  '....WWW.......................',
  '.....WWWW.....................',
  '......WWWWW...................',
  '.......WWWWWW......BB.........',
  '........WWWWWWW......BB.......',
  '.........WWWWWWW......BBBBB...',
  '..........WWWWWWW....BBBEBBBBB',
  'BBB......BBBBBBBBBBBBBBBB.....',
  '..BBBBBBBBBBBBBBBBBBBB........',
  '.......BBBBBBBBBBB............',
  '..........B....B..............',
  '.........BB...BB..............',
], [
  '',
  '',
  '',
  '',
  '...................BB.........',
  '.....................BB.......',
  '......................BBBBB...',
  '.....................BBBEBBBBB',
  'BBB......BBBBBBBBBBBBBBBB.....',
  '..BBBBBBBWWWWWWWWBBBBB........',
  '......WWWWWWWWWWW.............',
  '....WWWWWWWWWWW...............',
  '..WWWWWWWWWWW.................',
  '.WWWWWWWW.....................',
  'WWWWW.........................',
]];
const SVG = 'http://www.w3.org/2000/svg';

function svgEl(tag, attrs) {
  const n = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  return n;
}

function pterodactyl() {
  const svg = svgEl('svg', { viewBox: '0 0 30 18', 'shape-rendering': 'crispEdges', 'aria-hidden': 'true' });
  PTERO.forEach((rows, f) => {
    const g = svgEl('g', { class: `f${f + 1}` });
    rows.forEach((row, y) => {
      // One rect per run of equal pixels.
      for (const m of row.matchAll(/B+|W+|E+/g)) {
        g.append(svgEl('rect', { x: m.index, y, width: m[0].length, height: 1, class: m[0][0].toLowerCase() }));
      }
    });
    svg.append(g);
  });
  return svg;
}

const rnd = (a, b) => a + Math.random() * (b - a);

// A flock crossing the screen behind (and some in front of) the high scores.
function sky() {
  const layer = el('div', { class: 'egg-sky' });
  for (let i = 0; i < 6; i++) {
    const dur = rnd(7, 15);
    const fly = el('div', { class: `ptero${Math.random() < 0.5 ? ' rtl' : ''}${i === 0 ? ' front' : ''}` },
      el('div', { class: 'ptero-bob' }, pterodactyl()));
    // CSSOM, not a style attribute: allowed by the CSP.
    fly.style.setProperty('--y', `${rnd(4, 82).toFixed(1)}vh`);
    fly.style.setProperty('--w', `${Math.round(rnd(56, 140))}px`);
    fly.style.setProperty('--dur', `${dur.toFixed(1)}s`);
    fly.style.setProperty('--delay', `${(-rnd(0, dur)).toFixed(1)}s`);
    fly.style.setProperty('--flap', `${rnd(0.3, 0.5).toFixed(2)}s`);
    layer.append(fly);
  }
  return layer;
}

const SCORES = [
  ['DNS', 999999, "it's always DNS"],
  ['MTU', 1500, 'il pacchetto non passa, il ping sì'],
  ['TTL', 86400, 'aspetta la propagazione'],
  ['NTP', 314159, 'orologio avanti di 3 minuti'],
  ['SSH', 22, 'troppe connessioni: bannato'],
  ['TLS', 443, 'certificato scaduto ieri'],
  ['YOU', 1, 'hai provato a spegnere e riaccendere?'],
];

let credits = 99;
let open = null;

function show() {
  if (open) return;
  credits++;
  const coin = document.querySelector('footer.bottom .coin + span');
  if (coin) coin.textContent = `1P ready · credit ${credits}`;
  const rows = SCORES.map(([name, score, note], i) => el('tr', { class: i === 0 ? 'egg-top' : null },
    el('td', {}, `${i + 1}${i === 0 ? 'ST' : i === 1 ? 'ND' : i === 2 ? 'RD' : 'TH'}`),
    el('td', {}, name),
    el('td', { class: 'egg-score' }, String(score).padStart(6, '0')),
    el('td', { class: 'egg-note' }, note)));
  open = el('div', { class: 'egg', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'High scores', tabindex: '-1', onclick: hide },
    sky(),
    el('div', { class: 'egg-box' },
      el('p', { class: 'egg-title' }, '★ HIGH SCORES ★'),
      el('table', {}, el('tbody', {}, rows)),
      el('p', { class: 'egg-uptime' }, 'uptime 99.999% · nessun ticket aperto'),
      el('p', { class: 'egg-press' }, 'premi ESC per tornare al lavoro')));
  document.body.append(open);
  open.focus();
}

function hide() {
  open?.remove();
  open = null;
}

let pos = 0;
document.addEventListener('keydown', (e) => {
  if (open) {
    if (e.key === 'Escape' || e.key === 'Enter' || e.key === ' ') { e.preventDefault(); hide(); }
    return;
  }
  const key = e.key.length === 1 ? e.key.toLowerCase() : e.key;
  pos = key === KONAMI[pos] ? pos + 1 : (key === KONAMI[0] ? 1 : 0);
  if (pos === KONAMI.length) {
    pos = 0;
    // Pages autofocus their search field: don't leave the "ba" typed in it.
    const f = e.target;
    if (f instanceof HTMLInputElement || f instanceof HTMLTextAreaElement) {
      e.preventDefault();
      if (f.value.toLowerCase().endsWith('b')) f.value = f.value.slice(0, -1);
    }
    show();
  }
});

// Touch screens have no arrows: 7 quick clicks on "insert coin".
let clicks = 0;
let timer;
document.addEventListener('click', (e) => {
  if (!e.target.closest?.('footer.bottom .coin')) return;
  clearTimeout(timer);
  timer = setTimeout(() => { clicks = 0; }, 1500);
  if (++clicks >= 7) { clicks = 0; show(); }
});

console.log('%c▶ PLAYER 1 READY%c\n↑ ↑ ↓ ↓ ← → ← → B A', 'font: 16px monospace; color: #ffd23f; background: #0d0b1e; padding: 4px 8px', 'color: #3ee6ff');
