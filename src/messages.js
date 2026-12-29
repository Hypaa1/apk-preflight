// Every rule: its level, then [title, what to do] in both languages.
const revokeTr = 'Anahtarı iptal et, yenisini uygulamaya koyma. Sunucunda tut.';
const revokeEn = 'Revoke it and do not ship the new one. Keep it on your server.';
const key = (tr, en) => ({ level: 'fix', tr: [tr, revokeTr], en: [en, revokeEn] });

export const RULES = {
  'private-key': key('Özel anahtar bulundu', 'Private key found'),
  'aws-key': key('AWS anahtarı bulundu', 'AWS key found'),
  'google-secret': key('Google OAuth sırrı bulundu', 'Google OAuth secret found'),
  'github-token': key('GitHub anahtarı bulundu', 'GitHub token found'),
  'gitlab-token': key('GitLab anahtarı bulundu', 'GitLab token found'),
  'slack-token': key('Slack anahtarı bulundu', 'Slack token found'),
  'discord-webhook': key('Discord webhook adresi bulundu', 'Discord webhook found'),
  'telegram-token': key('Telegram bot anahtarı bulundu', 'Telegram bot token found'),
  'stripe-key': key('Stripe canlı anahtarı bulundu', 'Stripe live key found'),
  'ai-key': key('Yapay zekâ servisi anahtarı bulundu', 'AI service key found'),
  'sendgrid-key': key('SendGrid anahtarı bulundu', 'SendGrid key found'),
  'npm-token': key('npm anahtarı bulundu', 'npm token found'),
  keystore: { level: 'fix', tr: ['İmza anahtarı dosyası var', 'Bu dosyayı paketten çıkar. Yayınlandıysa anahtar ele geçmiş sayılır.'], en: ['Signing key file included', 'Remove it from the package. If it was published, treat the key as compromised.'] },
  debuggable: { level: 'fix', tr: ['Hata ayıklama açık', 'Yayın (release) derlemesi al; debuggable kapalı olmalı.'], en: ['Debugging is on', 'Make a release build; debuggable must be off.'] },
  'test-only': { level: 'fix', tr: ['Yalnız test için işaretli', 'testOnly ayarını kaldır, yayın derlemesi al.'], en: ['Marked as test-only', 'Remove testOnly and make a release build.'] },
  forbidden: { level: 'fix', tr: ['Yasakladığın yazı bulundu', 'preflight.json içinde bunu yasaklamıştın.'], en: ['Text you forbade was found', 'You listed it in preflight.json.'] },
  'google-api-key': { level: 'check', tr: ['Google API anahtarı var', 'Uygulamada durması olağan olabilir. Google Cloud’da paket adına ve gereken servislere kısıtla.'], en: ['Google API key present', 'This can be normal in an app. Restrict it to your package and needed APIs in Google Cloud.'] },
  'stripe-test-key': { level: 'check', tr: ['Stripe test anahtarı kalmış', 'Test ödemesi açık kalmış olabilir.'], en: ['Stripe test key left in', 'Test payments may still be on.'] },
  password: { level: 'check', tr: ['Şifreye benzeyen bir değer yazılı', 'Gerçek bir şifreyse paketten çıkar ve değiştir.'], en: ['A value that looks like a password', 'If it is real, remove it and change it.'] },
  'local-address': { level: 'check', tr: ['Yerel geliştirme adresi kalmış', 'Bu adres kullanıcının telefonunda çalışmaz.'], en: ['Local development address left in', 'This address will not work on a user’s phone.'] },
  'test-ads': { level: 'check', tr: ['AdMob test reklamı kimliği var', 'Yayında kullanılırsa reklam geliri gelmez.'], en: ['AdMob test ad ID present', 'It earns nothing if used in the release.'] },
  'source-map': { level: 'check', tr: ['Kaynak haritası bağlantısı var', 'Özgün kodunu gösterebilir. Yayın derlemesinde kapat.'], en: ['Source map link present', 'It can expose your original code. Turn it off for release.'] },
  debugger: { level: 'check', tr: ['debugger satırı kalmış', 'Yayından önce sil.'], en: ['debugger statement left in', 'Delete it before release.'] },
  'test-mode': { level: 'check', tr: ['Test, hile ya da yönetici izi var', 'Kullanıcı buna ulaşabiliyor mu, bak.'], en: ['Trace of a test, cheat or admin mode', 'Check whether users can reach it.'] },
  'leftover-file': { level: 'check', tr: ['Geliştirme dosyası kalmış', 'Gerekmiyorsa paketten çıkar.'], en: ['Development file left in', 'Remove it if it is not needed.'] },
  cleartext: { level: 'check', tr: ['Şifresiz HTTP bağlantısına izin var', 'Gerekmiyorsa usesCleartextTraffic="false" yap.'], en: ['Unencrypted HTTP is allowed', 'Set usesCleartextTraffic="false" unless you need it.'] },
  backup: { level: 'check', tr: ['Android yedeklemesi açık', 'Kayıtlar yedeğe girer. İstediğin buysa sorun değil.'], en: ['Android backup is on', 'App data goes into backups. Fine if that is what you want.'] },
  permission: { level: 'check', tr: ['Hassas izin isteniyor', 'Kullanmıyorsan kaldır; bir kütüphane eklemiş olabilir.'], en: ['Sensitive permission requested', 'Remove it if unused; a library may have added it.'] },
  'aab-manifest': { level: 'unread', tr: ['AAB ayar dosyasına bakılmadı', 'Ayarlar için aynı sürümün APK’sını da tara.'], en: ['AAB manifest settings not checked', 'Also scan the APK of the same version.'] },
  'manifest-unread': { level: 'unread', tr: ['Ayar dosyası okunamadı', 'debuggable ve izinler gibi ayarlara bakılamadı.'], en: ['Manifest could not be read', 'Settings such as debuggable and permissions were not checked.'] },
  'setting-unread': { level: 'unread', tr: ['Ayarın değeri başka dosyada', 'Bu ayarı kendin kontrol et.'], en: ['Setting is defined in another file', 'Check this setting yourself.'] },
  'binary-unread': { level: 'unread', tr: ['Dosyanın içi okunamadı', 'Şifreli, sıkıştırılmış ya da ikili olabilir. Paketlemeden önceki klasörü de tara.'], en: ['File content not readable', 'It may be encrypted, compressed or binary. Also scan the folder you build from.'] },
  'read-error': { level: 'unread', tr: ['Dosya açılamadı', 'Bozuk, şifreli ya da çok büyük olabilir.'], en: ['File could not be opened', 'It may be damaged, encrypted or too large.'] },
};

export const UI = {
  tr: {
    fix: 'DÜZELT', check: 'BAK', unread: 'BAKILAMADI', line: 'satır', more: n => `… ve ${n} yer daha`,
    verdictFix: n => `${n} sorunu düzeltmeden yayınlama.`,
    verdictCheck: n => `Düzeltilmesi şart bir şey bulunmadı, ama bakman gereken ${n} şey var.`,
    verdictClean: 'Bu kurallarla bir sorun bulunmadı.',
    caveat: 'Bu, uygulamanın güvenli olduğu anlamına gelmez; yalnız sık unutulan şeylere bakıldı.',
    stats: s => `${s.files} dosya. ${s.media} resim, ses ve yazı tipinin içine bakılmadı.` + (s.ignored ? ` ${s.ignored} bulgu preflight.json ile susturuldu.` : '') + (s.skipped.length ? ` Atlanan klasörler: ${s.skipped.join(', ')}.` : ''),
    errors: {
      'not-zip': 'Bu bir APK ya da AAB dosyası değil.', 'not-android': 'Bu dosyanın içinde Android uygulaması yok.',
      zip64: 'Bu dosya desteklenenden büyük (ZIP64).', 'damaged-zip': 'Dosya bozuk görünüyor.',
      'bad-config': 'preflight.json hatalı', 'no-file': 'Dosya ya da klasör okunamadı', 'empty': 'Klasörde dosya yok.', usage: 'Kullanım: apk-preflight <dosya.apk | dosya.aab | klasör> [--config preflight.json] [--lang tr|en]',
    },
  },
  en: {
    fix: 'FIX', check: 'CHECK', unread: 'NOT READ', line: 'line', more: n => `… and ${n} more`,
    verdictFix: n => `Do not release before fixing ${n} ${n === 1 ? 'problem' : 'problems'}.`,
    verdictCheck: n => `Nothing that must be fixed, but ${n} ${n === 1 ? 'thing needs' : 'things need'} a look.`,
    verdictClean: 'These rules found no problems.',
    caveat: 'This does not mean the app is secure; only commonly forgotten things were checked.',
    stats: s => `Files: ${s.files}. The content of ${s.media} images, sounds and fonts was not searched.` + (s.ignored ? ` Findings silenced by preflight.json: ${s.ignored}.` : '') + (s.skipped.length ? ` Skipped folders: ${s.skipped.join(', ')}.` : ''),
    errors: {
      'not-zip': 'This is not an APK or AAB file.', 'not-android': 'There is no Android app in this file.',
      zip64: 'This file is larger than supported (ZIP64).', 'damaged-zip': 'The file looks damaged.',
      'bad-config': 'Problem in preflight.json', 'no-file': 'Could not read the file or folder', 'empty': 'The folder has no files.', usage: 'Usage: apk-preflight <file.apk | file.aab | folder> [--config preflight.json] [--lang tr|en]',
    },
  },
};

export function errorText(e, lang) {
  const t = UI[lang].errors[e.code];
  return t ? t + (e.info ? `: ${e.info}` : '') : String(e.message ?? e);
}
