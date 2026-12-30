// What to look for in text. `code` rules run only on real text files, because
// compiled libraries legitimately contain such words.
export const TEXT_RULES = [
  // A header alone appears in crypto libraries, so key material must follow it.
  { id: 'private-key', re: /-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----(?:\\[nr]|\s|(?:Proc-Type|DEK-Info|Version|Comment):[^\n\\]*)*[A-Za-z0-9+/=]{40}/g, hide: true },
  { id: 'aws-key', re: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b(?<!EXAMPLE)/g },
  { id: 'google-secret', re: /GOCSPX-[\w-]{28}/g },
  { id: 'google-api-key', re: /AIza[\w-]{35}/g },
  { id: 'github-token', re: /gh[pousr]_[A-Za-z0-9]{36}|github_pat_\w{82}/g },
  { id: 'gitlab-token', re: /glpat-[\w-]{20}/g },
  { id: 'slack-token', re: /xox[abeprs]-[A-Za-z0-9-]{20,}|hooks\.slack\.com\/services\/T\w+\/B\w+\/\w{20,}/g },
  { id: 'discord-webhook', re: /discord(?:app)?\.com\/api\/webhooks\/\d+\/[\w-]{50,}/g },
  { id: 'telegram-token', re: /\b\d{8,10}:AA[\w-]{33}/g },
  { id: 'stripe-key', re: /[sr]k_live_[A-Za-z0-9]{20,}/g },
  { id: 'stripe-test-key', re: /[sr]k_test_[A-Za-z0-9]{20,}/g },
  { id: 'ai-key', re: /sk-ant-[a-z]+\d\d-[\w-]{60,}|sk-(?:proj|svcacct|admin)-[\w-]{40,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}/g },
  { id: 'sendgrid-key', re: /SG\.[\w-]{22}\.[\w-]{43}/g },
  { id: 'npm-token', re: /npm_[A-Za-z0-9]{36}/g },
  { id: 'password', code: true, hide: true, test: looksReal,
    re: /[\w-]*(?:passw(?:or)?d|secret|api[_-]?key|access[_-]?token|parola|sifre)["']?\s*[:=]\s*(["'])([^"'\s]{8,200})\1/gi },
  { id: 'local-address', re: /(?:https?|wss?):\/\/(?:localhost|127\.0\.0\.1|10\.0\.2\.2|\[::1\]|192\.168\.\d+\.\d+)(?::\d+)?/gi },
  { id: 'test-ads', re: /ca-app-pub-3940256099942544/g },
  { id: 'source-map', code: true, re: /[#@]\s*sourceMappingURL=/g },
  { id: 'debugger', code: true, only: /\.(m?js|html?)$/i, re: /(?<=^|[;{}\s])debugger(?=\s*(?:[;}]|$))/gm },
  { id: 'test-mode', code: true, re: /(?<![\p{L}\p{N}])(?:test[ _-]?mod[eu]|god[ _-]?mode|cheat[ _-]?(?:mode|menu)|debug[ _-]?menu|admin[ _-]?(?:panel|mode|menu)|yönetici[ _-]?(?:modu|paneli|menüsü)|hile[ _-]?(?:modu|menüsü))(?![\p{L}\p{N}])/giu },
];

function looksReal(m) {
  const value = m[2];
  return /\d/.test(value) && /[a-z]/i.test(value) && !/your|example|change|placeholder|xxxx|\$\{|\{\{|</i.test(value);
}

export const FILE_RULES = [
  { id: 'keystore', re: /\.(jks|keystore|p12|pfx)$/i },
  { id: 'leftover-file', re: /(^|\/)(\.env(\.\w+)?|\.DS_Store|Thumbs\.db|[^/]+\.(map|bak|orig|psd|swp))$/i },
];

const SENSITIVE = new Set(['CAMERA', 'RECORD_AUDIO', 'ACCESS_FINE_LOCATION', 'ACCESS_COARSE_LOCATION', 'ACCESS_BACKGROUND_LOCATION',
  'READ_CONTACTS', 'WRITE_CONTACTS', 'READ_SMS', 'SEND_SMS', 'RECEIVE_SMS', 'READ_CALL_LOG', 'WRITE_CALL_LOG', 'READ_PHONE_STATE',
  'READ_CALENDAR', 'WRITE_CALENDAR', 'BODY_SENSORS', 'MANAGE_EXTERNAL_STORAGE', 'READ_EXTERNAL_STORAGE', 'READ_MEDIA_IMAGES',
  'READ_MEDIA_VIDEO', 'QUERY_ALL_PACKAGES', 'SYSTEM_ALERT_WINDOW', 'REQUEST_INSTALL_PACKAGES']);

/** Findings in a parsed manifest: [{rule, detail?}]. Only the main manifest decides what a missing setting means. */
export function checkManifest(elements, isMain = true) {
  const out = [], app = elements.find(e => e.tag === 'application')?.attrs ?? {};
  const target = elements.find(e => e.tag === 'uses-sdk')?.attrs.targetSdkVersion;
  const flag = (attr, rule, standard) => {
    const value = app[attr] ?? (isMain && standard);
    if (value === true) out.push({ rule });
    else if (value !== false) out.push({ rule: 'setting-unread', detail: attr });
  };
  flag('debuggable', 'debuggable', false);
  flag('testOnly', 'test-only', false);
  flag('allowBackup', 'backup', true);
  // A network security config overrides usesCleartextTraffic, and we do not read that file.
  if (app.networkSecurityConfig !== undefined) out.push({ rule: 'setting-unread', detail: 'networkSecurityConfig' });
  else flag('usesCleartextTraffic', 'cleartext', typeof target === 'number' && target < 28);
  const seen = new Set();
  for (const { tag, attrs } of elements) {
    if (!/^uses-permission/.test(tag) || typeof attrs.name !== 'string') continue;
    const name = attrs.name.replace(/^android\.permission\./, '');
    if (SENSITIVE.has(name) && !seen.has(name)) { seen.add(name); out.push({ rule: 'permission', detail: name }); }
  }
  return out;
}
