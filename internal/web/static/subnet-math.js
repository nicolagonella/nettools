// Pure IPv4/IPv6 subnet arithmetic. Addresses are BigInt for both families
// (32 or 128 bits), so the same code handles v4 and v6. No DOM here.

export const BITS = { 4: 32, 6: 128 };

export function parseV4(s) {
  const parts = s.split('.');
  if (parts.length !== 4) return null;
  let n = 0n;
  for (const x of parts) {
    if (!/^\d{1,3}$/.test(x) || Number(x) > 255) return null;
    n = (n << 8n) | BigInt(x);
  }
  return n;
}

export function parseV6(input) {
  let s = input.toLowerCase().replace(/^\[(.*)\]$/, '$1').replace(/%.*$/, ''); // brackets, zone id
  if (s.includes('.')) {
    // Embedded IPv4 in the last 32 bits (::ffff:192.0.2.1).
    const c = s.lastIndexOf(':');
    const v4 = c < 0 ? null : parseV4(s.slice(c + 1));
    if (v4 == null) return null;
    s = `${s.slice(0, c + 1)}${(v4 >> 16n).toString(16)}:${(v4 & 0xffffn).toString(16)}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const split = (x) => (x === '' ? [] : x.split(':'));
  const head = split(halves[0]);
  let groups = head;
  if (halves.length === 2) {
    const tail = split(halves[1]);
    if (head.length + tail.length > 7) return null;
    groups = [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail];
  }
  if (groups.length !== 8) return null;
  let n = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    n = (n << 16n) | BigInt(`0x${g}`);
  }
  return n;
}

export function formatV4(n) {
  return [24n, 16n, 8n, 0n].map((s) => Number((n >> s) & 255n)).join('.');
}

function v6Groups(n) {
  const g = [];
  for (let i = 7n; i >= 0n; i--) g.push(Number((n >> (i * 16n)) & 0xffffn));
  return g;
}

// RFC 5952: lower case, the longest run (≥ 2) of zero groups becomes "::",
// the first one on ties.
export function formatV6(n) {
  const g = v6Groups(n);
  let best = -1;
  let bestLen = 0;
  for (let i = 0; i < 8;) {
    if (g[i] !== 0) { i++; continue; }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen) { best = i; bestLen = j - i; }
    i = j;
  }
  const hex = g.map((x) => x.toString(16));
  if (bestLen < 2) return hex.join(':');
  return `${hex.slice(0, best).join(':')}::${hex.slice(best + bestLen).join(':')}`;
}

export function expandV6(n) {
  return v6Groups(n).map((x) => x.toString(16).padStart(4, '0')).join(':');
}

export const fmt = (v, n) => (v === 4 ? formatV4(n) : formatV6(n));

export function parseAddr(s) {
  const v = s.includes(':') ? 6 : 4;
  const n = v === 4 ? parseV4(s) : parseV6(s);
  if (n == null) throw new Error(`Indirizzo non valido: ${s}`);
  return { v, n };
}

export function prefixMask(p, bits) {
  return p === 0 ? 0n : ((1n << BigInt(p)) - 1n) << BigInt(bits - p);
}

// Returns the prefix length of a contiguous mask, or -1.
export function maskToPrefix(mask, bits) {
  for (let p = 0; p <= bits; p++) if (prefixMask(p, bits) === mask) return p;
  return -1;
}

// "192.168.10.77/22", "10.0.0.1 255.255.240.0", "10.0.0.1/255.255.240.0",
// "2001:db8::1/48" or a bare address (host prefix).
export function parseCIDR(raw) {
  const s = raw.trim();
  let addr;
  let rest;
  if (s.includes('/')) {
    [addr, rest] = [s.slice(0, s.indexOf('/')).trim(), s.slice(s.indexOf('/') + 1).trim()];
  } else {
    const t = s.split(/\s+/);
    if (t.length > 2) throw new Error(`Formato non valido: ${s}`);
    [addr, rest] = t;
  }
  const { v, n } = parseAddr(addr);
  const bits = BITS[v];
  let p = bits;
  if (rest != null && rest !== '') {
    if (/^\d{1,3}$/.test(rest)) {
      p = Number(rest);
      if (p > bits) throw new Error(`Prefisso /${p} oltre il massimo /${bits}`);
    } else if (v === 4 && parseV4(rest) != null) {
      p = maskToPrefix(parseV4(rest), 32);
      if (p < 0) throw new Error(`Maschera non contigua: ${rest}`);
    } else {
      throw new Error(`Prefisso o maschera non validi: ${rest}`);
    }
  }
  return { v, bits, n, p };
}

// All the derived values of an address with prefix.
export function compute({ v, bits, n, p }) {
  const all = (1n << BigInt(bits)) - 1n;
  const mask = prefixMask(p, bits);
  const host = all ^ mask;
  const net = n & mask;
  const last = net | host;
  const size = 1n << BigInt(bits - p);
  let first = net;
  let lastUsable = last;
  let usable = size;
  // IPv4: network and broadcast are not usable, except /31 (RFC 3021,
  // point-to-point: both usable) and /32 (single host).
  if (v === 4 && p <= 30) {
    first = net + 1n;
    lastUsable = last - 1n;
    usable = size - 2n;
  }
  return { v, bits, n, p, mask, host, net, last, size, first, lastUsable, usable };
}

export function contains(info, n) {
  return (n & info.mask) === info.net;
}

// Special-purpose ranges (IANA registries); the longest match wins.
const RANGES = {
  4: [
    ['0.0.0.0/8', 'Questa rete (RFC 791)', 'warn'],
    ['10.0.0.0/8', 'Privato (RFC 1918)', 'info'],
    ['100.64.0.0/10', 'CGNAT, spazio condiviso (RFC 6598)', 'info'],
    ['127.0.0.0/8', 'Loopback', 'info'],
    ['169.254.0.0/16', 'Link-local (APIPA)', 'info'],
    ['172.16.0.0/12', 'Privato (RFC 1918)', 'info'],
    ['192.0.0.0/24', 'Assegnazioni IETF (RFC 6890)', 'warn'],
    ['192.0.2.0/24', 'Documentazione TEST-NET-1 (RFC 5737)', 'warn'],
    ['192.88.99.0/24', '6to4 relay anycast (deprecato)', 'warn'],
    ['192.168.0.0/16', 'Privato (RFC 1918)', 'info'],
    ['198.18.0.0/15', 'Benchmark (RFC 2544)', 'warn'],
    ['198.51.100.0/24', 'Documentazione TEST-NET-2 (RFC 5737)', 'warn'],
    ['203.0.113.0/24', 'Documentazione TEST-NET-3 (RFC 5737)', 'warn'],
    ['224.0.0.0/4', 'Multicast', 'info'],
    ['240.0.0.0/4', 'Riservato (classe E)', 'warn'],
    ['255.255.255.255/32', 'Broadcast limitato', 'info'],
  ],
  6: [
    ['::/128', 'Non specificato', 'warn'],
    ['::1/128', 'Loopback', 'info'],
    ['::ffff:0:0/96', 'IPv4-mapped', 'info'],
    ['64:ff9b::/96', 'NAT64 (RFC 6052)', 'info'],
    ['64:ff9b:1::/48', 'NAT64 locale (RFC 8215)', 'info'],
    ['100::/64', 'Discard (RFC 6666)', 'warn'],
    ['2001::/32', 'Teredo', 'info'],
    ['2001:db8::/32', 'Documentazione (RFC 3849)', 'warn'],
    ['2002::/16', '6to4', 'info'],
    ['3fff::/20', 'Documentazione (RFC 9637)', 'warn'],
    ['2000::/3', 'Unicast globale', 'ok'],
    ['fc00::/7', 'Unique Local Address, ULA (RFC 4193)', 'info'],
    ['fe80::/10', 'Link-local', 'info'],
    ['ff00::/8', 'Multicast', 'info'],
  ],
};

let parsedRanges = null;

export function classify(v, n) {
  parsedRanges ??= Object.fromEntries(Object.entries(RANGES).map(([fam, list]) =>
    [fam, list.map(([cidr, label, status]) => ({ info: compute(parseCIDR(cidr)), label, status }))]));
  let best = null;
  for (const r of parsedRanges[v]) {
    if (contains(r.info, n) && (!best || r.info.p > best.info.p)) best = r;
  }
  if (best) return { label: best.label, status: best.status };
  return v === 4 ? { label: 'Pubblico (unicast globale)', status: 'ok' } : { label: 'Riservato IETF', status: 'warn' };
}

// Classful class of an IPv4 address (historical, still asked about).
export function v4Class(n) {
  const a = Number(n >> 24n);
  if (a < 128) return 'A';
  if (a < 192) return 'B';
  if (a < 224) return 'C';
  if (a < 240) return 'D (multicast)';
  return 'E (riservata)';
}

// Name of the reverse zone covering the first `units` octets (v4) or
// nibbles (v6) of n.
export function zoneName(v, n, units) {
  if (v === 4) {
    const o = formatV4(n).split('.').slice(0, units).reverse();
    return [...o, 'in-addr.arpa'].join('.');
  }
  const nib = expandV6(n).replace(/:/g, '').slice(0, units).split('').reverse();
  return [...nib, 'ip6.arpa'].join('.');
}

// PTR owner name of a single address.
export const ptrName = (v, n) => zoneName(v, n, v === 4 ? 4 : 32);

// Reverse zones covering the network. Zones are cut on octet (v4) or nibble
// (v6) boundaries: a prefix in between spans several zones. IPv4 networks
// smaller than a /24 live inside one /24 zone (RFC 2317 for delegation).
export function reverseZones({ v, bits, net, p }, max = 16) {
  if (v === 4 && p > 24) {
    const zone = zoneName(4, net, 3);
    return { zones: [zone], total: 1n, rfc2317: p < 32 ? `${Number(net & 255n)}-${p}.${zone}` : null };
  }
  const unit = v === 4 ? 8 : 4;
  const b = Math.ceil(p / unit) * unit;
  const total = 1n << BigInt(b - p);
  const step = 1n << BigInt(bits - b);
  const zones = [];
  for (let i = 0n; i < total && i < BigInt(max); i++) zones.push(zoneName(v, net + i * step, b / unit));
  return { zones, total, rfc2317: null };
}

// Subnets of the given longer prefix; lists at most `max` of them.
export function split(info, np, max = 256) {
  const total = 1n << BigInt(np - info.p);
  const step = 1n << BigInt(info.bits - np);
  const list = [];
  for (let i = 0n; i < total && i < BigInt(max); i++) {
    list.push(compute({ v: info.v, bits: info.bits, n: info.net + i * step, p: np }));
  }
  return { total, list };
}

// Minimal list of CIDRs covering exactly the range [start, end].
export function rangeToCIDRs(start, end, bits) {
  const out = [];
  while (start <= end) {
    // Largest aligned block starting at `start` that does not pass `end`.
    let k = 0;
    while (k < bits && ((start >> BigInt(k)) & 1n) === 0n) k++;
    while (start + (1n << BigInt(k)) - 1n > end) k--;
    out.push({ net: start, p: bits - k });
    start += 1n << BigInt(k);
  }
  return out;
}

// Merges overlapping and adjacent networks of one family into the minimal
// list of covering prefixes (covering exactly the same addresses).
export function aggregate(nets, bits) {
  const sorted = [...nets].sort((a, b) => (a.net < b.net ? -1 : a.net > b.net ? 1 : 0));
  const ranges = [];
  for (const r of sorted) {
    const cur = ranges[ranges.length - 1];
    if (cur && r.net <= cur.last + 1n) {
      if (r.last > cur.last) cur.last = r.last;
    } else {
      ranges.push({ net: r.net, last: r.last });
    }
  }
  return ranges.flatMap((r) => rangeToCIDRs(r.net, r.last, bits));
}
