# apk-preflight

One last look at your Android app before release. It finds forgotten secrets, test leftovers and risky settings in an APK, an AAB or a folder.

[Türkçe](README.tr.md)

```text
FIX  Stripe live key found
  Revoke it and do not ship the new one. Keep it on your server.
  - assets/pay.js, line 12, sk_l…

CHECK  Local development address left in
  This address will not work on a user’s phone.
  - assets/game.js, line 340, http://localhost:3000

NOT READ  File content not readable
  It may be encrypted, compressed or binary. Also scan the folder you build from.
  - assets/data.bin

Do not release before fixing 1 problem.
```

**[Open the page](https://hypaa1.github.io/apk-preflight/)** and drop your file on it. Nothing to install.

It is made for people who build and release apps on their own. No account, no server, no dependencies. Your file stays on your computer.

## Use the command

You need [Node.js](https://nodejs.org) 22.2 or newer.

```sh
git clone https://github.com/Hypaa1/apk-preflight.git
cd apk-preflight
node bin/apk-preflight.js path/to/app.apk
```

You can also give it an `.aab` or a folder. Add `--lang tr` or `--lang en` to choose the language.

To run the page on your own computer, serve this folder and open it in a browser:

```sh
python -m http.server 8765 --bind 127.0.0.1
```

Then go to <http://127.0.0.1:8765>. The page blocks all network connections of its own while it scans.

| Exit code | Meaning |
|---|---|
| 0 | Nothing that must be fixed |
| 1 | At least one FIX |
| 2 | The scan could not run |

## What it checks

- **Secrets:** private keys, signing key files, and keys of AWS, Google, GitHub, GitLab, Slack, Discord, Telegram, Stripe, SendGrid, npm and AI services. Reports show only the first four characters.
- **Leftovers:** `localhost` addresses, `debugger`, source maps, AdMob test ads, test, cheat and admin modes, `.env` and backup files.
- **Settings:** `debuggable`, `testOnly`, unencrypted HTTP, backup, sensitive permissions.

## Your own rules

Pass a file with `--config preflight.json`. When you scan a folder, a `preflight.json` at its top is used by itself.

```json
{
  "forbid": ["internal-server-name", { "text": "beta", "level": "check" }],
  "ignore": [{ "rule": "local-address", "file": "assets/docs/*" }]
}
```

Rule names are the keys in [src/messages.js](src/messages.js).

## What it cannot do

- A clean report does not mean the app is secure.
- It cannot see inside encrypted files, nested archives, images or sounds. Unreadable files are listed as NOT READ.
- It reads the text inside compiled code but does not decompile it. Keys that are split up or built at run time are missed.
- It does not read AAB manifest settings. Scan an APK of the same version for those.
- It does not test whether a found key works.

For deeper security work, look at [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) and [APKLeaks](https://github.com/dwisiswant0/apkleaks).

## Contribute

Run the tests with `npm test`. A new rule needs its pattern in `src/rules.js`, both languages in `src/messages.js`, and a test. Never put a real key in an issue or a test.

## License

[MIT](LICENSE)
