import { openArchive, fromList, parseConfig, scan, PreflightError } from '../src/scan.js';
import { groupFindings, verdict, formatReport, printable } from '../src/report.js';
import { UI, errorText } from '../src/messages.js';

const TEXT = {
  tr: {
    title: 'Yayınlamadan önce bir bak', lead: 'Android uygulamanda unutulmuş şifre, test kalıntısı ya da riskli ayar var mı, birkaç saniyede gör.',
    choose: 'APK ya da AAB seç', drop: 'ya da dosyayı buraya bırak', folder: 'Klasör tara', config: 'Kendi kurallarını ekle (preflight.json)',
    private: 'Dosyan bilgisayarından çıkmaz. Tarama bu sayfanın içinde yapılır.', source: 'Kaynak kod', lang: 'English',
    busy: (a, b) => `Taranıyor: ${a} / ${b}`, reading: 'Dosya okunuyor…', done: 'Tarama bitti.', copy: 'Raporu kopyala', copied: 'Rapor kopyalandı.', copyFail: 'Kopyalanamadı.',
  },
  en: {
    title: 'One last look before release', lead: 'See in seconds whether your Android app still contains forgotten secrets, test leftovers or risky settings.',
    choose: 'Choose an APK or AAB', drop: 'or drop the file here', folder: 'Scan a folder', config: 'Add your own rules (preflight.json)',
    private: 'Your file never leaves your computer. The scan runs inside this page.', source: 'Source code', lang: 'Türkçe',
    busy: (a, b) => `Scanning: ${a} / ${b}`, reading: 'Reading the file…', done: 'Scan finished.', copy: 'Copy report', copied: 'Report copied.', copyFail: 'Could not copy.',
  },
};
const $ = id => document.getElementById(id);
let lang = navigator.language.startsWith('tr') ? 'tr' : 'en', result, error, config, configName, source, run = 0;

const el = (tag, className, ...children) => {
  const e = document.createElement(tag);
  if (className) e.className = className;
  e.append(...children);
  return e;
};
const say = (text, isError = false) => { $('status').textContent = text; $('status').className = isError ? 'error' : ''; };

function draw() {
  const t = TEXT[lang];
  document.documentElement.lang = lang;
  for (const e of document.querySelectorAll('[data-t]')) e.textContent = t[e.dataset.t];
  $('lang').textContent = t.lang;
  $('lang').lang = lang === 'tr' ? 'en' : 'tr';
  $('configName').textContent = configName ? printable(configName) : t.config;
  if (error) say(printable(errorText(error, lang)), true);
  $('report').hidden = !result;
  if (!result) return;
  const v = verdict(result, lang), copy = el('button', '', t.copy);
  copy.type = 'button';
  copy.onclick = () => navigator.clipboard.writeText(formatReport(result, lang)).then(() => say(t.copied), () => say(t.copyFail, true));
  $('report').replaceChildren(
    el('h2', `verdict ${v.level}`, v.text), el('p', 'note', UI[lang].caveat), el('p', 'note', printable(UI[lang].stats(result.stats))), copy,
    ...groupFindings(result, lang).map(g => el('article', 'finding',
      el('h3', '', el('span', `tag ${g.level}`, g.label), g.title), el('p', '', g.advice),
      el('ul', '', ...g.places.map(p => el('li', '', p)), ...(g.more ? [el('li', '', g.more)] : [])))),
  );
}

async function start(open) {
  source = open;
  const mine = ++run;
  result = error = undefined;
  draw();
  say(TEXT[lang].reading);
  try {
    const input = await open();
    let last = 0;
    const found = await scan({
      ...input, config: config ?? input.config,
      onProgress: async (a, b) => {
        if (performance.now() - last < 80) return;
        if (mine === run) say(TEXT[lang].busy(a, b));
        await new Promise(r => setTimeout(r)); // lets the page redraw
        last = performance.now();
      },
    });
    if (mine !== run) return;
    result = found;
    say(TEXT[lang].done);
  } catch (e) {
    if (mine !== run) return;
    error = e;
  }
  draw();
  if (result) $('report').focus();
}

const bytes = async file => {
  try { return new Uint8Array(await file.arrayBuffer()); } catch { throw new PreflightError('no-file', file.name); }
};
const startFile = file => file && start(async () => openArchive(await bytes(file)));
// Clearing the value lets the same file be chosen again after a rebuild.
const onPick = (id, fn) => $(id).addEventListener('change', e => { const files = [...e.target.files]; e.target.value = ''; if (files.length) fn(files); });

onPick('file', ([f]) => startFile(f));
onPick('folder', files => start(() => fromList(files.map(f => ({
  name: f.webkitRelativePath.split('/').slice(1).join('/'), read: () => bytes(f),
})))));
onPick('config', async ([f]) => {
  try { config = parseConfig(new TextDecoder().decode(await bytes(f))); configName = f.name; error = undefined; say(''); } catch (e) { config = configName = undefined; error = e; }
  draw();
  if (!error && source) start(source);
});
$('lang').onclick = () => { lang = lang === 'tr' ? 'en' : 'tr'; if (!error) say(''); draw(); };
for (const type of ['dragover', 'dragleave', 'drop']) addEventListener(type, e => {
  e.preventDefault();
  $('drop').classList.toggle('over', type === 'dragover');
  if (type === 'drop') startFile(e.dataTransfer.files[0]);
});
draw();
