import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { fake, makeZip, manifest } from './helpers.js';

const bin = fileURLToPath(new URL('../bin/apk-preflight.js', import.meta.url));
const dir = mkdtempSync(join(tmpdir(), 'preflight-'));
test.after(() => rmSync(dir, { recursive: true }));
const cli = (...args) => spawnSync(process.execPath, [bin, ...args], { cwd: dir, encoding: 'utf8' });
const save = (name, files) => { writeFileSync(join(dir, name), makeZip({ 'AndroidManifest.xml': manifest(), ...files })); return name; };

test('exit code 0 when there is nothing to fix', () => {
  const r = cli(save('ok.apk', {}), '--lang', 'en');
  assert.equal(r.status, 0, r.stderr);
});
test('exit code 1 when something must be fixed', () => {
  const r = cli(save('bad.apk', { 'assets/a.js': fake.stripe }), '--lang', 'tr');
  assert.equal(r.status, 1, r.stderr); assert.match(r.stdout, /DÜZELT/);
});
test('exit code 2 when it could not run', () => {
  writeFileSync(join(dir, 'x.apk'), 'nope'); writeFileSync(join(dir, 'bad.json'), '{');
  for (const args of [[], ['missing.apk'], ['x.apk'], ['ok.apk', '--config', 'bad.json'], ['ok.apk', '--lang', 'de'], ['--nope']]) {
    const r = cli(...args); assert.equal(r.status, 2, args.join(' ')); assert.ok(r.stderr); assert.doesNotMatch(r.stderr, /\n\s+at /);
  }
});
test('scans a folder', () => {
  writeFileSync(join(dir, 'k.js'), fake.stripe);
  const r = cli('.', '--lang', 'en'); assert.equal(r.status, 1); assert.match(r.stdout, /k\.js/);
});
