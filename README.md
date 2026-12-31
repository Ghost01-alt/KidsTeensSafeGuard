# Kids/Teens SafeGuard

Kids/Teens SafeGuard is a parental-control project. A parent uses a website to choose which websites and apps a child or teen may use. The Windows program and the Android app follow those rules on the device.

This repository holds the **source code** and Kizito's Python learning files. Built downloads (`.exe` and `.apk` files) are **not** stored in the repo. You build those yourself from the source, or download them from the live website after they have been uploaded there.

Signing keys, API keys, passwords, and user data are also not included.

## What is in each folder

| Folder | What it is |
| --- | --- |
| `website/` | The parent website. It runs on Cloudflare as a Worker (a small server program). Parents log in here, manage devices, and download the apps. |
| `windows/` | The Windows 4.0.1 program, written in Python. It includes a built-in installer, a build script, a repair script, and tests. |
| `android/` | The Android 2.1.0 app, written in Java. It includes the app source, pictures, fonts, a build script, and a test. |
| `python-lessons/` | Beginner Python lessons, study notes, and an earlier learning project that blocks apps and websites. |

## Website

1. In `website/wrangler.toml`, replace the placeholder D1 and KV IDs with your own.
2. For a new database, run the schema from the `website` folder:
   - `npx wrangler d1 execute DB --file=schema.sql --remote`
3. Upload each image and font in `website/assets/` to the FILES KV namespace, using the file name as the key.
4. In `website/worker.js`, replace the placeholder sender address `noreply@example.com` with your verified sender address.
5. Set the Resend secret: `npx wrangler secret put RESEND_API_KEY`
6. Deploy: `npx wrangler deploy`

The website can also serve built Windows and Android downloads from KV. Upload your own builds to make downloads available. The optional older `background.jpg` asset is not included.

## Windows

Run `build.bat` on Windows, or run `py -m PyInstaller KidsTeensSafeGuard.spec` from the `windows` folder. Run the resulting executable as administrator to install it; the installer is part of `KidsTeensSafeGuard.py`. `fix-safeguard.ps1` repairs an installation.

## Android

Requires JDK 17, Android SDK platform 34, Android build-tools 34.0.0, and zip. Set `JAVA_HOME` and `ANDROID_SDK_ROOT` for your computer.

Create your own signing key, or use your existing private key to publish updates to an already installed app. Set `SAFEGUARD_KEYSTORE` to the keystore path and `SAFEGUARD_KEY_ALIAS` to its alias (default: `safeguard`). Export `KSPW` with the keystore password, then run `bash android/build.sh`.

The clients currently point to the existing Kids/Teens SafeGuard website. Change their server addresses if you deploy your own copy.
