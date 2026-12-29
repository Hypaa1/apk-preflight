// Pulls readable text out of Android's binary formats.
const view = b => new DataView(b.buffer, b.byteOffset, b.byteLength);
const utf8 = new TextDecoder(), utf16 = new TextDecoder('utf-16le');

/** Strings of the pool that starts at `at` (binary XML and resources.arsc). */
export function readPool(bytes, at) {
  const v = view(bytes);
  if (v.getUint16(at, true) !== 1) throw new Error('no string pool');
  const count = v.getUint32(at + 8, true), isUtf8 = v.getUint32(at + 16, true) & 0x100;
  const base = at + v.getUint32(at + 20, true), table = at + v.getUint16(at + 2, true), out = [];
  if (table + count * 4 > bytes.length) throw new Error('bad string pool');
  for (let i = 0; i < count; i++) {
    let p = base + v.getUint32(table + i * 4, true), n;
    if (isUtf8) {
      p += v.getUint8(p) & 0x80 ? 2 : 1;
      n = v.getUint8(p++);
      if (n & 0x80) n = ((n & 0x7f) << 8) | v.getUint8(p++);
      out.push(utf8.decode(bytes.subarray(p, p + n)));
    } else {
      n = v.getUint16(p, true); p += 2;
      if (n & 0x8000) { n = ((n & 0x7fff) << 16) | v.getUint16(p, true); p += 2; }
      out.push(utf16.decode(bytes.subarray(p, p + n * 2)));
    }
  }
  return out;
}

// Attribute names can be stripped from release builds; the numeric ids always stay.
const ATTRS = {
  0x01010003: 'name', 0x0101000f: 'debuggable', 0x01010270: 'targetSdkVersion', 0x01010272: 'testOnly',
  0x01010280: 'allowBackup', 0x010104ec: 'usesCleartextTraffic', 0x01010527: 'networkSecurityConfig',
};

export const isBinaryXml = b => b[0] === 3 && b[1] === 0 && b[2] === 8 && b[3] === 0;

/** Elements of a binary XML file: [{tag, attrs}]. A value that points to a resource becomes {ref}. */
export function readBinaryXml(bytes) {
  const v = view(bytes), out = [];
  if (!isBinaryXml(bytes)) throw new Error('not binary XML');
  let pool = [], ids = [];
  for (let p = 8; p + 8 <= bytes.length;) {
    const type = v.getUint16(p, true), head = v.getUint16(p + 2, true), size = v.getUint32(p + 4, true);
    if (size < 8 || p + size > bytes.length) throw new Error('bad chunk');
    if (type === 1) pool = readPool(bytes, p);
    else if (type === 0x0180) ids = Array.from({ length: (size - head) / 4 }, (_, i) => v.getUint32(p + head + i * 4, true));
    else if (type === 0x0102) {
      const e = p + head, step = v.getUint16(e + 10, true), count = v.getUint16(e + 12, true), attrs = {};
      for (let i = 0, a = e + v.getUint16(e + 8, true); i < count; i++, a += step) {
        const n = v.getUint32(a + 4, true), kind = v.getUint8(a + 15), data = v.getUint32(a + 16, true);
        attrs[ATTRS[ids[n]] ?? pool[n]] = kind === 3 ? pool[data] : kind === 0x12 ? data !== 0
          : kind === 1 || kind === 2 || kind === 7 ? { ref: data } : data;
      }
      out.push({ tag: pool[v.getUint32(e + 4, true)], attrs });
    }
    p += size;
  }
  if (!out.length) throw new Error('empty XML');
  return out;
}

/** The same shape from a source AndroidManifest.xml. */
export function readTextXml(text) {
  const out = [];
  for (const [, tag, rest] of text.replace(/<!--[\s\S]*?-->/g, '').matchAll(/<([A-Za-z][\w:.-]*)((?:[^<>"']|"[^"]*"|'[^']*')*)>/g)) {
    const attrs = {};
    for (const [, k, a, b] of rest.matchAll(/([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) {
      const s = a ?? b;
      attrs[k.replace(/^android:/, '')] = s === 'true' ? true : s === 'false' ? false : /^\d+$/.test(s) ? +s : /^[@$]/.test(s) ? { ref: s } : s;
    }
    out.push({ tag, attrs });
  }
  if (!out.length) throw new Error('empty XML');
  return out;
}

export const isDex = b => b[0] === 0x64 && b[1] === 0x65 && b[2] === 0x78 && b[3] === 0x0a;

export function dexStrings(bytes) {
  const v = view(bytes), count = v.getUint32(56, true), table = v.getUint32(60, true), out = [];
  if (table + count * 4 > bytes.length) throw new Error('bad dex');
  for (let i = 0; i < count; i++) {
    let p = v.getUint32(table + i * 4, true);
    while (v.getUint8(p++) & 0x80);
    let end = p;
    while (end < bytes.length && bytes[end]) end++;
    out.push(utf8.decode(bytes.subarray(p, end)));
  }
  return out;
}

/** Runs of six or more plain characters, stored as one or two bytes each. */
export function looseStrings(bytes) {
  const out = [], plain = c => (c >= 32 && c < 127) || c === 9 || c === 10 || c === 13;
  for (let i = 0; i < bytes.length;) {
    if (!plain(bytes[i])) { i++; continue; }
    const step = bytes[i + 1] === 0 ? 2 : 1;
    let j = i, s = '';
    while (j < bytes.length && plain(bytes[j]) && (step === 1 || bytes[j + 1] === 0)) { s += String.fromCharCode(bytes[j]); j += step; }
    if (s.length >= 6) out.push(s);
    i = j;
  }
  return out;
}

/** Decoded text, or null when the file is binary. */
export function asText(b) {
  if (b[0] === 0xff && b[1] === 0xfe) return utf16.decode(b);
  for (const c of b) if (c < 32 && c !== 9 && c !== 10 && c !== 12 && c !== 13) return null;
  try { return new TextDecoder('utf-8', { fatal: true }).decode(b); } catch { return new TextDecoder('windows-1254').decode(b); }
}

const MAGIC = ['89504e47', 'ffd8ff', '47494638', '4f676753', '494433', '774f4646', '774f4632', '4f54544f', '0001000000', '52494646', '1a45dfa3', '664c6143'];
/** Images, fonts, sound and video: counted, not searched. */
export function isMedia(name, b) {
  const hex = Array.from(b.subarray(0, 12), x => x.toString(16).padStart(2, '0')).join('');
  return MAGIC.some(m => hex.startsWith(m)) || hex.startsWith('66747970', 8) || (/\.(mp3|aac)$/i.test(name) && b[0] === 0xff && b[1] >= 0xe0);
}
