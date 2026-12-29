// Minimal ZIP reader for browsers and Node. It reads the central directory, as Android does.
const MAX_ENTRY = 256 * 1024 * 1024;

export class PreflightError extends Error {
  constructor(code, info = '') { super(info ? `${code}: ${info}` : code); this.code = code; this.info = info; }
}

export function readZip(bytes) {
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let end = -1;
  for (let i = bytes.length - 22, stop = Math.max(0, i - 65535); i >= stop; i--)
    if (v.getUint32(i, true) === 0x06054b50) { end = i; break; }
  if (end < 0) throw new PreflightError('not-zip');
  const count = v.getUint16(end + 10, true), files = [];
  let p = v.getUint32(end + 16, true);
  if (count === 0xffff || p === 0xffffffff) throw new PreflightError('zip64');
  try {
    for (let i = 0; i < count; i++) {
      if (v.getUint32(p, true) !== 0x02014b50) throw new RangeError();
      const flags = v.getUint16(p + 8, true), method = v.getUint16(p + 10, true);
      const packed = v.getUint32(p + 20, true), nameLen = v.getUint16(p + 28, true), at = v.getUint32(p + 42, true);
      const name = new TextDecoder().decode(bytes.subarray(p + 46, p + 46 + nameLen));
      p += 46 + nameLen + v.getUint16(p + 30, true) + v.getUint16(p + 32, true);
      if (name.endsWith('/')) continue;
      files.push({
        name,
        read: async () => {
          if (flags & 1) throw new Error('encrypted');
          if (v.getUint32(at, true) !== 0x04034b50) throw new Error('bad header');
          const start = at + 30 + v.getUint16(at + 26, true) + v.getUint16(at + 28, true);
          if (start + packed > bytes.length) throw new Error('truncated');
          const data = bytes.subarray(start, start + packed);
          if (method === 0) return data;
          if (method !== 8) throw new Error('unknown compression');
          return inflate(data);
        },
      });
    }
  } catch { throw new PreflightError('damaged-zip'); }
  return files;
}

async function inflate(data) {
  const reader = new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader();
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > MAX_ENTRY) { await reader.cancel(); throw new Error('too large'); }
    chunks.push(value);
  }
  const out = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) { out.set(c, at); at += c.length; }
  return out;
}
