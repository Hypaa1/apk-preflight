#!/usr/bin/env node
import { readFile, readdir, stat } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';
import { parseArgs } from 'node:util';
import { openArchive, fromList, parseConfig, scan, skippedDir, PreflightError } from '../src/scan.js';
import { formatReport, printable } from '../src/report.js';
import { errorText } from '../src/messages.js';

let lang = Intl.DateTimeFormat().resolvedOptions().locale.startsWith('tr') ? 'tr' : 'en';

async function listFolder(root, dir = root) {
  const out = [];
  for (const e of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, e.name), name = relative(root, path).split(sep).join('/');
    if (e.isDirectory()) {
      if (skippedDir(`${name}/x`)) out.push({ name: `${name}/x` }); // kept so the report can name it
      else out.push(...await listFolder(root, path));
    } else if (e.isFile()) out.push({ name, read: () => readFile(path) });
  }
  return out;
}

async function main() {
  let args;
  try {
    args = parseArgs({ allowPositionals: true, options: { config: { type: 'string' }, lang: { type: 'string' }, help: { type: 'boolean', short: 'h' } } });
  } catch { throw new PreflightError('usage'); }
  const { values, positionals } = args;
  if (values.lang === 'tr' || values.lang === 'en') lang = values.lang;
  else if (values.lang !== undefined) throw new PreflightError('usage');
  if (values.help) return console.log(errorText(new PreflightError('usage'), lang));
  if (positionals.length !== 1) throw new PreflightError('usage');

  const reading = path => () => { throw new PreflightError('no-file', path); };
  const target = positionals[0], info = await stat(target).catch(reading(target));
  const input = info.isDirectory() ? await fromList(await listFolder(target))
    : openArchive(new Uint8Array(await readFile(target).catch(reading(target))));
  if (info.isDirectory() && !input.files.length) throw new PreflightError('empty');
  if (values.config) input.config = parseConfig(await readFile(values.config, 'utf8').catch(reading(values.config)));
  const result = await scan(input);
  console.log(formatReport(result, lang));
  process.exitCode = result.findings.some(f => f.level === 'fix') ? 1 : 0;
}

main().catch(e => { console.error(printable(errorText(e, lang))); process.exitCode = 2; });
