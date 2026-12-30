// Builds small fake packages in memory. No real app or real key is used.
import { crc32, deflateRawSync } from 'node:zlib';

export const enc = s => new TextEncoder().encode(s);

export function makeZip(files) {
  const parts = [], central = [];
  let offset = 0;
  for (const [name, content] of Object.entries(files)) {
    const raw = Buffer.from(content), n = Buffer.from(name), packed = deflateRawSync(raw);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(8, 8);
    local.writeUInt32LE(crc32(raw), 14); local.writeUInt32LE(packed.length, 18);
    local.writeUInt32LE(raw.length, 22); local.writeUInt16LE(n.length, 26);
    const c = Buffer.alloc(46);
    c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(20, 4); c.writeUInt16LE(20, 6); c.writeUInt16LE(8, 10);
    c.writeUInt32LE(crc32(raw), 16); c.writeUInt32LE(packed.length, 20); c.writeUInt32LE(raw.length, 24);
    c.writeUInt16LE(n.length, 28); c.writeUInt32LE(offset, 42);
    parts.push(local, n, packed); central.push(c, n);
    offset += 30 + n.length + packed.length;
  }
  const dir = Buffer.concat(central), end = Buffer.alloc(22), count = Object.keys(files).length;
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(count, 8); end.writeUInt16LE(count, 10);
  end.writeUInt32LE(dir.length, 12); end.writeUInt32LE(offset, 16);
  return new Uint8Array(Buffer.concat([...parts, dir, end]));
}

const IDS = {
  name: 0x01010003, debuggable: 0x0101000f, targetSdkVersion: 0x01010270, testOnly: 0x01010272,
  allowBackup: 0x01010280, usesCleartextTraffic: 0x010104ec, networkSecurityConfig: 0x01010527,
};

function stringPool(strings) {
  const offsets = [], data = [];
  let at = 0;
  for (const s of strings) {
    const b = Buffer.alloc(4 + s.length * 2);
    b.writeUInt16LE(s.length, 0); b.write(s, 2, 'utf16le');
    offsets.push(at); at += b.length; data.push(b);
  }
  while (at % 4) { data.push(Buffer.alloc(1)); at++; }
  const h = Buffer.alloc(28 + offsets.length * 4);
  h.writeUInt16LE(1, 0); h.writeUInt16LE(28, 2); h.writeUInt32LE(h.length + at, 4);
  h.writeUInt32LE(strings.length, 8); h.writeUInt32LE(h.length, 20);
  offsets.forEach((o, i) => h.writeUInt32LE(o, 28 + i * 4));
  return Buffer.concat([h, ...data]);
}

/** elements: [[tag, {attr: true | false | number | string | {ref: number}}], ...] */
export function makeManifest(elements, { stripNames = false } = {}) {
  const attrs = Object.keys(IDS), pool = attrs.map(a => (stripNames ? '' : a));
  const str = s => { let i = pool.indexOf(s, attrs.length); if (i < 0) i = pool.push(s) - 1; return i; };
  const nodes = elements.map(([tag, a]) => {
    const list = Object.entries(a), b = Buffer.alloc(36 + list.length * 20);
    b.writeUInt16LE(0x0102, 0); b.writeUInt16LE(16, 2); b.writeUInt32LE(b.length, 4);
    b.writeUInt32LE(0xffffffff, 16); b.writeUInt32LE(str(tag), 20);
    b.writeUInt16LE(20, 24); b.writeUInt16LE(20, 26); b.writeUInt16LE(list.length, 28);
    list.forEach(([k, v], i) => {
      const p = 36 + i * 20;
      const [type, data] = typeof v === 'boolean' ? [0x12, v ? 0xffffffff : 0]
        : typeof v === 'number' ? [0x10, v] : typeof v === 'string' ? [0x03, str(v)] : [0x01, v.ref];
      b.writeUInt32LE(0xffffffff, p); b.writeUInt32LE(attrs.indexOf(k), p + 4);
      b.writeUInt32LE(type === 3 ? data : 0xffffffff, p + 8);
      b.writeUInt16LE(8, p + 12); b[p + 15] = type; b.writeUInt32LE(data, p + 16);
    });
    return b;
  });
  const map = Buffer.alloc(8 + attrs.length * 4);
  map.writeUInt16LE(0x0180, 0); map.writeUInt16LE(8, 2); map.writeUInt32LE(map.length, 4);
  attrs.forEach((a, i) => map.writeUInt32LE(IDS[a], 8 + i * 4));
  const body = Buffer.concat([stringPool(pool), map, ...nodes]), head = Buffer.alloc(8);
  head.writeUInt16LE(3, 0); head.writeUInt16LE(8, 2); head.writeUInt32LE(8 + body.length, 4);
  return Buffer.concat([head, body]);
}

export function makeDex(strings) {
  const head = Buffer.alloc(112 + strings.length * 4), data = [];
  head.write('dex\n035\0', 0, 'latin1');
  head.writeUInt32LE(strings.length, 56); head.writeUInt32LE(112, 60);
  let at = head.length;
  strings.forEach((s, i) => {
    head.writeUInt32LE(at, 112 + i * 4);
    const b = Buffer.from(`${String.fromCharCode(s.length)}${s}\0`, 'latin1');
    data.push(b); at += b.length;
  });
  return Buffer.concat([head, ...data]);
}

export const SAFE_APP = { debuggable: false, allowBackup: false, usesCleartextTraffic: false };
export const manifest = (app = {}, extra = []) => makeManifest([
  ['manifest', {}], ['uses-sdk', { targetSdkVersion: 35 }], ...extra, ['application', { ...SAFE_APP, ...app }],
]);

// Built from pieces so that secret scanners do not mistake this file for a leak.
export const fake = {
  pem: ['-----BEGIN ', 'PRIVATE KEY-----\n', 'QUJD'.repeat(16), '\n-----END ', 'PRIVATE KEY-----'].join(''),
  aws: 'AK' + 'IA' + 'ABCDEFGH' + 'IJKLMNOP',
  stripe: 'sk_' + 'live_' + 'a1B2c3D4'.repeat(3),
  github: 'gh' + 'p_' + 'a1B2c3D4e5F6'.repeat(3),
  google: 'AI' + 'za' + 'a1B2c'.repeat(7),
};

// An AAB keeps its manifest as protobuf (aapt2's XmlNode message).
const varint = n => { const out = []; do { out.push((n % 128) | (n > 127 ? 128 : 0)); n = Math.floor(n / 128); } while (n); return Buffer.from(out); };
const num = (id, n) => Buffer.concat([varint(id * 8), varint(n)]);
const msg = (id, ...parts) => { const b = Buffer.concat(parts.map(p => Buffer.from(p))); return Buffer.concat([varint(id * 8 + 2), varint(b.length), b]); };

export function makeProtoManifest(elements, { stripNames = false } = {}) {
  const [[, rootAttrs] = ['', {}], ...rest] = elements;
  const node = (tag, attrs, children = []) => msg(1, msg(3, tag), ...Object.entries(attrs).map(([k, v]) => {
    const item = typeof v === 'boolean' ? [msg(6, msg(7, num(8, v ? 1 : 0)))] : typeof v === 'number' ? [msg(6, msg(7, num(6, v)))]
      : typeof v === 'object' ? [msg(6, msg(1, num(2, v.ref)))] : [];
    return msg(4, msg(2, stripNames ? '' : k), msg(3, typeof v === 'object' ? '' : String(v)), num(5, IDS[k]), ...item);
  }), ...children.map(c => msg(5, c)));
  return node('manifest', rootAttrs, rest.map(([tag, attrs]) => node(tag, attrs)));
}
