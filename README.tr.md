# apk-preflight

Android uygulamanı yayınlamadan önce son bir bakış. APK, AAB ya da klasörün içinde unutulmuş şifreleri, test kalıntılarını ve riskli ayarları bulur.

[English](README.md)

```text
DÜZELT  Stripe canlı anahtarı bulundu
  Anahtarı iptal et, yenisini uygulamaya koyma. Sunucunda tut.
  - assets/odeme.js, satır 12, sk_l…

BAK  Yerel geliştirme adresi kalmış
  Bu adres kullanıcının telefonunda çalışmaz.
  - assets/oyun.js, satır 340, http://localhost:3000

BAKILAMADI  Dosyanın içi okunamadı
  Şifreli, sıkıştırılmış ya da ikili olabilir. Paketlemeden önceki klasörü de tara.
  - assets/veri.bin

1 sorunu düzeltmeden yayınlama.
```

**[Sayfayı aç](https://hypaa1.github.io/apk-preflight/)** ve dosyanı üstüne bırak. Kurulum gerekmez.

Tek başına uygulama ya da oyun yapıp yayınlayanlar için hazırlandı. Hesap, sunucu ve dış kütüphane yok. Dosyan bilgisayarında kalır.

## Komutla kullanım

[Node.js](https://nodejs.org) 22.2 ya da üstü gerekir.

```sh
git clone https://github.com/Hypaa1/apk-preflight.git
cd apk-preflight
node bin/apk-preflight.js uygulamam.apk --lang tr
```

APK yerine `.aab` ya da klasör de verebilirsin.

Sayfayı kendi bilgisayarında çalıştırmak istersen bu klasörde şunu çalıştır:

```sh
python -m http.server 8765 --bind 127.0.0.1
```

Sonra <http://127.0.0.1:8765> adresini aç. Sayfa, tarama yaparken kendi ağ bağlantılarını kapalı tutar.

| Çıkış kodu | Anlamı |
|---|---|
| 0 | Düzeltilmesi şart bir şey yok |
| 1 | En az bir DÜZELT var |
| 2 | Tarama yapılamadı |

## Nelere bakar

- **Gizli bilgiler:** özel anahtarlar, imza dosyaları; AWS, Google, GitHub, GitLab, Slack, Discord, Telegram, Stripe, SendGrid, npm ve yapay zekâ servislerinin anahtarları. Raporda yalnız ilk dört karakter görünür.
- **Kalıntılar:** `localhost` adresleri, `debugger`, kaynak haritaları, AdMob test reklamları, test, hile ve yönetici modları, `.env` ve yedek dosyaları.
- **Ayarlar:** `debuggable`, `testOnly`, şifresiz HTTP, yedekleme, hassas izinler.

## Kendi kuralların

`--config preflight.json` ile ver. Klasör tararken en üstteki `preflight.json` kendiliğinden kullanılır.

```json
{
  "forbid": ["ic-sunucu-adi", { "text": "beta", "level": "check" }],
  "ignore": [{ "rule": "local-address", "file": "assets/belge/*" }]
}
```

`forbid` yasak yazılardır, `ignore` ise susturmak istediğin bulgular. Kural adları [src/messages.js](src/messages.js) dosyasındadır.

## Neyi yapamaz

- Temiz rapor, uygulamanın güvenli olduğu anlamına gelmez.
- Şifreli dosyaların, iç içe arşivlerin, resim ve seslerin içini göremez. Okuyamadığı dosyaları BAKILAMADI diye yazar.
- Derlenmiş kodun içindeki yazıları okur, kodu geri çevirmez. Parçalanmış ya da çalışırken oluşturulan anahtarları kaçırır.
- AAB’nin ayar dosyasını okumaz. Ayarlar için aynı sürümün APK’sını tara.
- Bulduğu anahtarın çalışıp çalışmadığını denemez.

## Katkı

Testler: `npm test`. Yeni kural için `src/rules.js` içinde kalıbı, `src/messages.js` içinde iki dildeki yazısı ve bir testi gerekir. Sorun bildirirken ya da test yazarken gerçek anahtar paylaşma.

## Lisans

[MIT](LICENSE)
