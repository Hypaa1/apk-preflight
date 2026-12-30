import { readZip, PreflightError } from './zip.js';
import { TEXT_RULES, FILE_RULES, checkManifest } from './rules.js';
import { RULES } from './messages.js';
import * as bin from './binary.js';

export { PreflightError };
const SKIP_DIRS = new Set(['.git', 'node_modules']);
const NO_CONFIG = { forbid: [], ignore: [] };
// Build by-products that are always binary and carry nothing worth a warning.
// In an AAB, res/*.xml files are protobuf; their plain strings are still searched.
const AAB_XML = /^[^/]+\/res\/.+\.xml$/;
const ROUTINE = /^(BUNDLE-METADATA\/|(base\/root\/)?META-INF\/|(base\/)?assets\/dexopt\/)|\.(so|pb|kotlin_builtins|kotlin_module|prof|profm)$|(^|\/)DebugProbesKt\.bin$/;

/** Opens an APK or AAB held in memory. */
export function openArchive(bytes) {
  const files = readZip(bytes), names = new Set(files.map(f => f.name));
  if (names.has('AndroidManifest.xml')) return { kind: 'apk', files };
  if (names.has('BundleConfig.pb') || names.has('base/manifest/AndroidManifest.xml')) return { kind: 'aab', files };
  throw new PreflightError('not-android');
}

export const skippedDir = path => path.split('/').slice(0, -1).find(d => SKIP_DIRS.has(d));

/** Opens a folder given as [{name, read}]. A preflight.json at its top is used as the config. */
export async function fromList(list) {
  const skipped = new Set(), files = [];
  let config;
  for (const f of list) {
    const dir = skippedDir(f.name);
    if (dir) skipped.add(dir);
    else if (f.name === 'preflight.json') config = parseConfig(new TextDecoder().decode(await f.read()));
    else files.push(f);
  }
  return { kind: 'folder', files, config, skipped: [...skipped].sort() };
}

export function parseConfig(text) {
  const bad = why => { throw new PreflightError('bad-config', why); };
  let c;
  try { c = JSON.parse(text.replace(/^\uFEFF/, '')); } catch (e) { bad(e.message); }
  if (!c || typeof c !== 'object' || Array.isArray(c)) bad('{ }');
  for (const k of Object.keys(c)) if (k !== 'forbid' && k !== 'ignore') bad(k);
  for (const k of ['forbid', 'ignore']) if (c[k] !== undefined && !Array.isArray(c[k])) bad(k);
  const forbid = (c.forbid ?? []).map(x => {
    const { text, level = 'fix' } = typeof x === 'string' ? { text: x } : x ?? {};
    if (typeof text !== 'string' || !text.trim() || !['fix', 'check'].includes(level)) bad('forbid');
    return { text, level, re: new RegExp(text.replace(/[\\^$.*+?()[\]{}|/]/g, '\\$&'), 'giu') };
  });
  const ignore = (c.ignore ?? []).map(x => {
    if (!x || !Object.hasOwn(RULES, x.rule ?? '') || (x.file !== undefined && typeof x.file !== 'string')) bad('ignore');
    const glob = (x.file ?? '*').split('*').map(s => s.replace(/[\\^$.+?()[\]{}|/]/g, '\\$&')).join('.*');
    return { rule: x.rule, re: new RegExp(`^${glob}$`, 's') };
  });
  return { forbid, ignore };
}

/** Scans what openArchive or fromList returned. Nothing leaves this function except the report. */
export async function scan({ kind, files, config, skipped = [], onProgress }) {
  const { forbid, ignore } = config ?? NO_CONFIG, findings = [], stats = { files: files.length, media: 0, ignored: 0, skipped };
  const seen = new Set();
  const add = f => {
    const key = JSON.stringify([f.rule, f.file, f.line, f.detail]);
    if (seen.has(key)) return;
    seen.add(key);
    if (ignore.some(i => i.rule === f.rule && i.re.test(f.file))) stats.ignored++;
    else findings.push({ level: RULES[f.rule].level, ...f });
  };
  let done = 0;
  for (const { name, read } of files) {
    await onProgress?.(++done, files.length);
    for (const r of FILE_RULES) if (r.re.test(name)) add({ rule: r.id, file: name });
    let bytes;
    try { bytes = await read(); } catch { add({ rule: 'read-error', file: name }); continue; }
    if (bin.isMedia(name, bytes)) { stats.media++; continue; }

    const text = bin.asText(bytes), manifest = /(^|\/)AndroidManifest\.xml$/.test(name);
    if (manifest && (kind === 'folder' || name === 'AndroidManifest.xml' || (kind === 'aab' && /^[^/]+\/manifest\//.test(name)))) {
      try {
        const elements = kind === 'aab' ? bin.readProtoXml(bytes)
          : bin.isBinaryXml(bytes) ? bin.readBinaryXml(bytes) : bin.readTextXml(text ?? '');
        for (const f of checkManifest(elements, kind !== 'aab' || name.startsWith('base/'))) add({ ...f, file: name });
      } catch { add({ rule: 'manifest-unread', file: name }); }
    }
    if (text !== null) searchText(text, name, true, forbid, add);
    else {
      const { strings, known } = binaryStrings(name, bytes, kind);
      if (!known && !(manifest && kind !== 'folder') && !FILE_RULES[0].re.test(name)) add({ rule: 'binary-unread', file: name });
      searchText(strings.join('\n'), name, false, forbid, add);
    }
  }
  const order = { fix: 0, check: 1, unread: 2 };
  findings.sort((a, b) => order[a.level] - order[b.level]);
  return { kind, findings, stats };
}

function binaryStrings(name, bytes, kind) {
  try {
    if (bin.isDex(bytes)) return { strings: bin.dexStrings(bytes), known: true };
    if (bin.isBinaryXml(bytes)) return { strings: bin.readPool(bytes, 8), known: true };
    if (/(^|\/)resources\.arsc$/.test(name)) return { strings: bin.readPool(bytes, 12), known: true };
  } catch { return { strings: bin.looseStrings(bytes), known: false }; }
  return { strings: bin.looseStrings(bytes), known: ROUTINE.test(name) || (kind === 'aab' && AAB_XML.test(name)) };
}

function searchText(text, file, isText, forbid, add) {
  let starts;
  const lineOf = index => {
    if (!isText) return undefined;
    if (!starts) { starts = [0]; for (let i = -1; (i = text.indexOf('\n', i + 1)) >= 0;) starts.push(i + 1); }
    let lo = 0, hi = starts.length;
    while (hi - lo > 1) { const mid = (lo + hi) >> 1; if (starts[mid] <= index) lo = mid; else hi = mid; }
    return lo + 1;
  };
  const taken = [];
  for (const r of TEXT_RULES) {
    if ((r.code && !isText) || (r.only && !r.only.test(file))) continue;
    for (const m of text.matchAll(r.re)) {
      if (r.test && !r.test(m)) continue;
      const end = m.index + m[0].length, secret = SECRETS.has(r.id);
      if (r.id === 'password' && taken.some(([a, b]) => a < end && b > m.index)) continue;
      if (secret) taken.push([m.index, end]);
      const detail = r.hide ? undefined : secret ? `${m[0].slice(0, 4)}…` : m[0].slice(0, 60);
      add({ rule: r.id, file, line: lineOf(m.index), detail });
    }
  }
  for (const w of forbid) for (const m of text.matchAll(w.re)) add({ rule: 'forbidden', level: w.level, file, line: lineOf(m.index), detail: w.text });
}

const PUBLIC = new Set(['local-address', 'test-ads', 'source-map', 'debugger', 'test-mode', 'password']);
const SECRETS = new Set(TEXT_RULES.map(r => r.id).filter(id => !PUBLIC.has(id)));
