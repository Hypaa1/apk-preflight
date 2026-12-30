import test from 'node:test';
import assert from 'node:assert/strict';
import { openArchive, scan, fromList, parseConfig } from '../src/scan.js';
import { formatReport } from '../src/report.js';
import { RULES } from '../src/messages.js';
import { enc, fake, makeDex, makeManifest, makeProtoManifest, makeZip, manifest } from './helpers.js';

const run = async (files, config) => scan({
  ...openArchive(makeZip({ 'AndroidManifest.xml': manifest(), ...files })), config: config && parseConfig(JSON.stringify(config)),
});
const rules = r => r.findings.map(f => f.rule).sort();
const one = (r, rule) => {
  const hit = r.findings.filter(f => f.rule === rule);
  assert.equal(hit.length, 1, `${rule}: ${JSON.stringify(r.findings)}`);
  return hit[0];
};

test('a clean app has no findings', async () => {
  const r = await run({ 'assets/index.html': '<h1>Hello</h1>', 'classes.dex': makeDex(['Hello', 'localhost']) });
  assert.deepEqual(r.findings, []);
});

test('finds secrets with file and line, and never prints them whole', async () => {
  const r = await run({ 'assets/a.js': `let a;\nlet k="${fake.stripe}";\n`, 'assets/key.txt': fake.pem, 'assets/b.json': `{"x":"${fake.aws}"}` });
  assert.deepEqual(rules(r), ['aws-key', 'private-key', 'stripe-key']);
  const s = one(r, 'stripe-key');
  assert.equal(s.level, 'fix'); assert.equal(s.file, 'assets/a.js'); assert.equal(s.line, 2);
  const all = JSON.stringify(r) + formatReport(r, 'tr') + formatReport(r, 'en');
  for (const secret of [fake.stripe, fake.aws, 'QUJDQUJD']) assert.ok(!all.includes(secret));
});

test('a PEM header alone, as found in crypto libraries, is not a key', async () => {
  const r = await run({ 'classes.dex': makeDex(['-----BEGIN ' + 'PRIVATE KEY-----']) });
  assert.deepEqual(r.findings, []);
});

test('finds secrets inside dex strings, even behind a printable length byte', async () => {
  const r = await run({ 'classes.dex': makeDex(['x'.repeat(8) + ' ' + fake.github + ' '.repeat(23)]) });
  assert.equal(one(r, 'github-token').line, undefined);
});

test('a Google API key is a check, not a fix', async () => {
  assert.equal(one(await run({ 'assets/a.js': fake.google }), 'google-api-key').level, 'check');
});

test('assigned passwords are reported by name only', async () => {
  const r = await run({ 'assets/a.js': `const dbPassword = "hunter2hunter2"; const password = "your_password"` });
  assert.ok(!JSON.stringify(one(r, 'password')).includes('hunter2'));
});

test('finds leftovers', async () => {
  const r = await run({
    'assets/a.js': 'fetch("http://localhost:3000");\ndebugger;\nif (testMode) {}\n//# sourceMappingURL=a.js.map',
    'assets/a.js.map': '{}', 'assets/.env': 'A=1', 'assets/release.jks': 'x',
    'assets/ad.js': 'ca-app-pub-3940256099942544/6300978111',
  });
  assert.deepEqual(rules(r), ['debugger', 'keystore', 'leftover-file', 'leftover-file', 'local-address', 'source-map', 'test-ads', 'test-mode']);
});

test('reads risky manifest settings', async () => {
  const m = manifest({ debuggable: true, testOnly: true, usesCleartextTraffic: true, allowBackup: true },
    [['uses-permission', { name: 'android.permission.RECORD_AUDIO' }], ['uses-permission', { name: 'android.permission.INTERNET' }]]);
  const r = await run({ 'AndroidManifest.xml': m });
  assert.deepEqual(rules(r), ['backup', 'cleartext', 'debuggable', 'permission', 'test-only']);
  assert.equal(one(r, 'debuggable').level, 'fix');
  assert.equal(one(r, 'permission').detail, 'RECORD_AUDIO');
});

test('reads manifests whose attribute names were stripped', async () => {
  const m = makeManifest([['application', { debuggable: true, allowBackup: false, usesCleartextTraffic: false }]], { stripNames: true });
  one(await run({ 'AndroidManifest.xml': m }), 'debuggable');
});

test('uses platform defaults when settings are missing', async () => {
  const old = makeManifest([['uses-sdk', { targetSdkVersion: 27 }], ['application', {}]]);
  assert.deepEqual(rules(await run({ 'AndroidManifest.xml': old })), ['backup', 'cleartext']);
});

test('says so when a setting points to a resource it cannot resolve', async () => {
  const r = await run({ 'AndroidManifest.xml': manifest({ debuggable: { ref: 0x7f010001 }, networkSecurityConfig: { ref: 0x7f020001 } }) });
  assert.equal(r.findings.filter(f => f.rule === 'setting-unread' && f.level === 'unread').length, 2);
});

test('never presents an unreadable file as clean', async () => {
  const blob = Uint8Array.from({ length: 500 }, (_, i) => (i * 197 + 31) % 256);
  const r = await run({ 'assets/tr.bin': blob, 'AndroidManifest.xml': enc('broken') });
  assert.deepEqual(r.findings.map(f => [f.rule, f.level]).sort(), [['binary-unread', 'unread'], ['manifest-unread', 'unread']]);
});

test('a damaged entry is reported and the rest is still scanned', async () => {
  const zip = Buffer.from(makeZip({ 'AndroidManifest.xml': manifest(), 'a.txt': 'x'.repeat(50), 'b.js': fake.stripe }));
  zip.fill(0xff, zip.indexOf('a.txt') + 5, zip.indexOf('a.txt') + 8);
  assert.deepEqual(rules(await scan(openArchive(new Uint8Array(zip)))), ['read-error', 'stripe-key']);
});

const aab = (base, files = {}) => scan(openArchive(makeZip({ 'BundleConfig.pb': 'x', 'base/manifest/AndroidManifest.xml': base, ...files })));

test('an AAB manifest gives the same findings as the APK manifest', async () => {
  const elements = [['manifest', {}], ['uses-sdk', { targetSdkVersion: 27 }],
    ['uses-permission', { name: 'android.permission.CAMERA' }], ['uses-permission', { name: 'android.permission.INTERNET' }],
    ['application', { debuggable: true, testOnly: true, networkSecurityConfig: { ref: 0x7f020001 } }]];
  for (const options of [{}, { stripNames: true }]) {
    const fromAab = await aab(makeProtoManifest(elements, options));
    const fromApk = await scan(openArchive(makeZip({ 'AndroidManifest.xml': makeManifest(elements, options) })));
    const plain = r => r.findings.map(f => [f.rule, f.level, f.detail]);
    assert.deepEqual(plain(fromAab), plain(fromApk));
    assert.deepEqual(rules(fromAab), ['backup', 'debuggable', 'permission', 'setting-unread', 'test-only']);
  }
});

test('a clean AAB has no findings', async () => {
  const safe = { debuggable: false, allowBackup: false, usesCleartextTraffic: false };
  const r = await aab(makeProtoManifest([['manifest', {}], ['application', safe]]), { 'base/res/ikon.xml': '\x0a\x00' });
  assert.deepEqual(r.findings, []);
});

test('other AAB modules are read, without assuming defaults they do not decide', async () => {
  const safe = { allowBackup: false, usesCleartextTraffic: false };
  const r = await aab(makeProtoManifest([['manifest', {}], ['application', safe]]), {
    'harita/manifest/AndroidManifest.xml': makeProtoManifest([['manifest', {}], ['uses-permission', { name: 'android.permission.ACCESS_FINE_LOCATION' }], ['application', {}]]),
  });
  assert.equal(one(r, 'permission').file, 'harita/manifest/AndroidManifest.xml');
  assert.equal(r.findings.length, 1);
});

test('a broken AAB manifest is reported and the rest is still searched', async () => {
  for (const broken of ['\x0a\x00', '\x0a\x7fabc', '\xff\xff\xff'])
    assert.deepEqual(rules(await aab(Buffer.from(broken, 'latin1'), { 'base/assets/a.js': fake.stripe })), ['manifest-unread', 'stripe-key']);
});

test('rejects files that are not Android packages', () => {
  assert.throws(() => openArchive(enc('hello')), { code: 'not-zip' });
  assert.throws(() => openArchive(makeZip({ 'a.txt': 'x' })), { code: 'not-android' });
});

test('folders: skips .git and node_modules, reads text manifests and preflight.json', async () => {
  const list = Object.entries({
    '.git/config': fake.stripe, 'node_modules/x/a.js': fake.stripe, 'src/oyun.js': 'gizliKelime',
    'AndroidManifest.xml': '<manifest><!-- <application android:debuggable="true"/> --><application android:debuggable="true" android:allowBackup="false"/></manifest>',
    'preflight.json': '{"forbid":["gizlikelime"]}',
  }).map(([name, s]) => ({ name, read: async () => enc(s) }));
  const r = await scan(await fromList(list));
  assert.deepEqual(rules(r), ['debuggable', 'forbidden']);
  assert.deepEqual(r.stats.skipped, ['.git', 'node_modules']);
});

test('config: forbidden words and ignored findings', async () => {
  const files = { 'assets/a.js': 'http://localhost:1\nTOPSECRETNAME', 'assets/b.js': 'http://localhost:1' };
  const r = await run(files, { forbid: [{ text: 'topsecretname', level: 'check' }], ignore: [{ rule: 'local-address', file: 'assets/a*' }] });
  assert.deepEqual(rules(r), ['forbidden', 'local-address']);
  assert.equal(one(r, 'local-address').file, 'assets/b.js');
  assert.equal(r.stats.ignored, 1);
});

test('config mistakes are errors, not silence', () => {
  for (const bad of ['{', '[]', '{"forbidden":[]}', '{"forbid":[""]}', '{"ignore":[{"rule":"nope"}]}', '{"ignore":[{}]}'])
    assert.throws(() => parseConfig(bad), { code: 'bad-config' }, bad);
});

test('report: both languages, safe file names, no promise of safety', async () => {
  const clean = await run({});
  assert.match(formatReport(clean, 'tr'), /güvenli olduğu anlamına gelmez/);
  assert.match(formatReport(clean, 'en'), /does not mean the app is secure/);
  const r = await run({ 'assets/\x1b[2Jx.js': fake.stripe });
  assert.ok(!formatReport(r, 'tr').includes('\x1b'));
  assert.match(formatReport(r, 'tr'), /DÜZELT[\s\S]*yayınlama/);
  for (const [id, m] of Object.entries(RULES)) assert.ok(m.level && m.tr[0] && m.tr[1] && m.en[0] && m.en[1], id);
});
