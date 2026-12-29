import { RULES, UI } from './messages.js';

const MAX_PLACES = 10;
// File names come from the package, so control characters must not reach the terminal.
export const printable = s => String(s).replace(/[\p{Cc}\p{Cf}]/gu, '?');

/** Findings grouped by rule, ready to show: [{level, label, title, advice, places, more}]. */
export function groupFindings({ findings }, lang) {
  const ui = UI[lang], groups = new Map();
  for (const f of findings) {
    const id = `${f.level} ${f.rule}`;
    if (!groups.has(id)) groups.set(id, { level: f.level, label: ui[f.level], title: RULES[f.rule][lang][0], advice: RULES[f.rule][lang][1], all: [] });
    groups.get(id).all.push(printable([f.file, f.line && `${ui.line} ${f.line}`, f.detail].filter(Boolean).join(', ')));
  }
  return [...groups.values()].map(({ all, ...g }) => ({
    ...g, count: all.length, places: all.slice(0, MAX_PLACES), more: all.length > MAX_PLACES ? ui.more(all.length - MAX_PLACES) : '',
  }));
}

export function verdict({ findings }, lang) {
  const ui = UI[lang], n = level => findings.filter(f => f.level === level).length;
  if (n('fix')) return { level: 'fix', text: ui.verdictFix(n('fix')) };
  if (findings.length) return { level: 'check', text: ui.verdictCheck(findings.length) };
  return { level: 'clean', text: ui.verdictClean };
}

export function formatReport(result, lang) {
  const ui = UI[lang], out = [];
  for (const g of groupFindings(result, lang)) {
    out.push(`${g.label}  ${g.title}`, `  ${g.advice}`, ...g.places.map(p => `  - ${p}`));
    if (g.more) out.push(`  ${g.more}`);
    out.push('');
  }
  out.push(verdict(result, lang).text, ui.caveat, printable(ui.stats(result.stats)));
  return out.join('\n');
}
